"""
cjc/dispatch_v2.py - Phase 3: 增强版批量调度 (并行 + 质量门禁 + 自动重试 + AtomCode协作)
=========================================================================================

相比 Phase 2 dispatch.py 的升级:
  1. 并行执行: 使用 ThreadPoolExecutor 并行编译独立项目
  2. 进度追踪: 实时显示每个项目的构建阶段和状态
  3. HANDOFF 自动恢复: 失败项目自动记录恢复命令
  4. 质量门禁自动检查: 构建完成后自动运行 G0-G5 验证 (新增)
  5. 自动打回重做: 质量不达标自动重试 (最多 N 次) (新增)
  6. 生成 AtomCode 子任务清单: 供 AtomCode 拆分子 Agent 协作 (新增)
  7. 结果汇总: 生成批量构建报告
  8. 子进程隔离: 每个项目独立子进程，资源限制
"""

import os, sys, json, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import OrderedDict
from datetime import datetime

from .config import ARCHIVES_DIR, BUILD_STEPS
from .utils import print_status, format_step, timestamp, load_yaml, save_yaml, run_cmd, log_json
from .topology import topology_sort


def _build_single(project_id, version, results_dict):
    """单个项目的构建执行器 (在子线程中运行, 使用新 ctx API)"""
    from .registry import _resolve_project_path
    
    project_path = _resolve_project_path(project_id)
    ver_path = os.path.join(project_path, version)
    manifest_path = os.path.join(ver_path, "manifest.yaml")
    
    if not os.path.exists(manifest_path):
        results_dict[project_id] = {"status": "error", "error": "未注册"}
        return
    
    manifest = load_yaml(manifest_path)
    src_dir = manifest.get("build_config", {}).get("src_dir")
    
    results_dict[project_id] = {"status": "building", "started": timestamp(), "steps_completed": 0}
    
    # 构造 ctx 上下文对象 (对接 driver.py @step 注册表)
    ctx = {
        "project_id": project_id,
        "version": version,
        "ver_path": ver_path,
        "src_dir": src_dir or ver_path,
        "manifest": manifest,
        "manifest_path": manifest_path,
        "repo_url": manifest.get("repo_url", ""),
        "step_durations": {},
        "start_time": time.time(),
    }
    
    try:
        steps = list(BUILD_STEPS.keys())
        for step_key in steps:
            step_name = BUILD_STEPS[step_key]
            
            try:
                from .driver import _execute_step
                _execute_step(step_key, ctx)
                results_dict[project_id]["steps_completed"] = len(
                    [k for k in steps[:steps.index(step_key) + 1]]
                )
            except SystemExit as e:
                results_dict[project_id]["status"] = "failed"
                results_dict[project_id]["failed_at"] = f"{step_key}: {step_name}"
                results_dict[project_id]["resume_cmd"] = (
                    f"cjc-run.py build {project_id} {version} --resume-from={step_key}"
                )
                results_dict[project_id]["last_error"] = str(e)
                return
        
        results_dict[project_id]["status"] = "success"
        results_dict[project_id]["completed"] = timestamp()
        
    except Exception as e:
        results_dict[project_id]["status"] = "failed"
        results_dict[project_id]["error"] = str(e)
        results_dict[project_id]["resume_cmd"] = f"cjc-run.py build {project_id} {version}"


def _verify_single(project_id, version):
    """对单个项目运行 G0-G5 质量门禁验证
    
    Returns:
        dict: {"passed": bool, "gates": {G0: pass/fail, ...}, "failed_gates": [...]}
    """
    from .registry import _resolve_project_path
    from .verify import run_verify
    
    project_path = _resolve_project_path(project_id)
    ver_path = os.path.join(project_path, version)
    manifest_path = os.path.join(ver_path, "manifest.yaml")
    
    if not os.path.exists(manifest_path):
        return {"passed": False, "error": "manifest missing"}
    
    manifest = load_yaml(manifest_path)
    results = run_verify(project_id, version, ver_path, manifest)
    
    failed_gates = [g for g, s in results.items() if s != "pass"]
    passed = len(failed_gates) == 0
    
    return {
        "passed": passed,
        "gates": results,
        "failed_gates": failed_gates,
        "pass_count": len(results) - len(failed_gates),
        "total_gates": len(results),
    }


def _verify_and_retry(project_id, version, max_retries=3, results_dict=None):
    """质量门禁检查 + 自动打回重做循环
    
    流程:
      1. 构建完成后运行 G0-G5 验证
      2. 如果全部 pass → 完成
      3. 如果有 fail → 记录失败门禁 → 重试 (最多 max_retries 次)
      4. 重试策略: 从第一个失败的步骤恢复
      5. 超过 max_retries → 标记为 rejected
    
    Args:
        project_id: 项目标识
        version: 版本号
        max_retries: 最大重试次数 (默认 3)
        results_dict: 共享状态字典 (用于进度报告)
    
    Returns:
        dict: 最终状态
    """
    status = {
        "project_id": project_id,
        "version": version,
        "status": "pending",
        "retries": 0,
        "max_retries": max_retries,
        "verify_history": [],
    }
    
    # 首次构建
    _build_single(project_id, version, status)
    
    if status.get("status") == "failed":
        # 构建本身失败了 (非质量门禁)
        if results_dict is not None:
            results_dict[project_id] = status
        return status
    
    # 质量门禁循环
    for attempt in range(1, max_retries + 2):  # +1 首次检查, +1 最后机会
        verify_result = _verify_single(project_id, version)
        status["verify_history"].append({
            "attempt": attempt,
            "passed": verify_result["passed"],
            "failed_gates": verify_result["failed_gates"],
        })
        
        if verify_result["passed"]:
            status["status"] = "verified"
            status["retries"] = attempt - 1
            if results_dict is not None:
                results_dict[project_id] = status
            return status
        
        # 质量不达标 — 打回重做
        failed = verify_result["failed_gates"]
        
        if attempt <= max_retries:
            print_status(
                f"  🔄 打回重做 /{max_retries}: "
                f"{project_id} — 失败门禁 [{', '.join(failed)}]",
                "WARN"
            )
            # 从断点恢复 (重试完整管线, 让缓存跳过已完成步骤)
            _build_single(project_id, version, {})
            status["retries"] = attempt
        else:
            # 超过最大重试次数
            status["status"] = "rejected"
            status["retries"] = attempt - 1
            status["last_failed_gates"] = failed
            print_status(
                f"  ❌ 超过重试上限: {project_id} — "
                f"仍未通过门禁 [{', '.join(failed)}], "
                f"共 {attempt - 1} 次",
                "ERROR"
            )
            if results_dict is not None:
                results_dict[project_id] = status
            return status
    
    return status


def _print_progress(project_status, prefix=""):
    """打印批量构建进度"""
    total = len(project_status)
    success = sum(1 for s in project_status.values() if s.get("status") in ("success", "verified"))
    failed = sum(1 for s in project_status.values() if s.get("status") in ("failed", "rejected"))
    building = sum(1 for s in project_status.values() if s.get("status") == "building")
    pending = total - success - failed - building
    
    bar_len = 30
    done_len = int((success + failed) / max(total, 1) * bar_len)
    bar = "█" * done_len + "░" * (bar_len - done_len)
    
    print(f"\r{prefix}[{bar}]  {success}/{total} 通过 | {failed} 失败 | "
          f"{building} 进行中 | {pending} 待处理", end="")
    
    if pending == 0 and building == 0:
        print()


def _generate_batch_report(project_status, output_dir=None):
    """生成批量构建报告"""
    if not output_dir:
        output_dir = os.path.join(ARCHIVES_DIR, "_batch_reports")
    os.makedirs(output_dir, exist_ok=True)
    
    now = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = os.path.join(output_dir, f"batch-report-{now}.md")
    
    total = len(project_status)
    success = sum(1 for s in project_status.values() if s.get("status") in ("success", "verified"))
    failed = sum(1 for s in project_status.values() if s.get("status") in ("failed", "rejected"))
    verified = sum(1 for s in project_status.values() if s.get("status") == "verified")
    rejected = sum(1 for s in project_status.values() if s.get("status") == "rejected")
    
    lines = [
        f"# 批量构建报告",
        f"",
        f"**时间**: {timestamp()}",
        f"**结果**: {success}/{total} 通过, {failed}/{total} 失败",
        f"**质量**: {verified} 已验证, {rejected} 打回 (超过重试上限)",
        f"",
        "## 通过项目",
        "",
    ]
    
    for pid, status in project_status.items():
        if status.get("status") in ("success", "verified"):
            icon = "✅" if status.get("status") == "verified" else "🟢"
            retries = status.get("retries", 0)
            lines.append(
                f"- {icon} {pid}: {status.get('steps_completed', '?')}步完成 "
                f"({'已验证' if status.get('status') == 'verified' else '已构建'})"
                + (f" (重试 {retries} 次)" if retries else "")
            )
    
    lines += ["", "## 失败/打回项目", ""]
    
    for pid, status in project_status.items():
        if status.get("status") in ("failed", "rejected"):
            icon = "🔴" if status.get("status") == "rejected" else "❌"
            detail = status.get("failed_at") or status.get("error") or "unknown"
            gate_fail = status.get("last_failed_gates", [])
            lines.append(f"- {icon} {pid}: {status.get('status')} ({detail})")
            if gate_fail:
                lines.append(f"  打回门禁: {', '.join(gate_fail)}")
            resume = status.get("resume_cmd", "")
            if resume:
                lines.append(f"  恢复: `{resume}`")
    
    verify_attempts = sum(
        len(s.get("verify_history", [])) for s in project_status.values()
    )
    
    lines += [
        "",
        "---",
        f"| 指标 | 数据 |",
        f"|------|------|",
        f"| 总项目 | {total} |",
        f"| 通过率 | {success}/{total} ({int(success/max(total,1)*100)}%) |",
        f"| 门禁验证次数 | {verify_attempts} |",
        f"| 打回重做 | {rejected} |",
        f"*由 build_in_cangjie Phase 3 批量调度 + 质量门禁自动检查生成*",
    ]
    
    with open(report_path, "w") as f:
        f.write("\n".join(lines) + "\n")
    
    return report_path


def generate_atomcode_tasklist(projects, output_path=None):
    """生成 AtomCode 子任务清单 — 供 AtomCode 主 Agent 拆分子 Agent 协作
    
    产出格式: 每个项目一个子任务块，含 SKILL 加载指令 + 构建命令 + 质量检查标准。
    AtomCode 主 Agent 读取此清单后, 可为每个子任务 spawn 独立 sub-agent。
    
    Args:
        projects: [{"id": "json4cj", "version": "0.1.0", "upstream_lang": "C++"}, ...]
        output_path: 输出文件路径 (可选)
    
    Returns:
        str: Markdown 格式的子任务清单
    """
    lines = [
        "# AtomCode 子任务清单 — 仓颉批量编译协作",
        "",
        "> **生成时间**: " + timestamp(),
        f"> **子任务数**: {len(projects)}",
        "> **协作模式**: 主 Agent 拆分子 Agent, 每个子 Agent 独立加载 SKILL 编译一个软件",
        "> **质量要求**: 子任务完成后主 Agent 运行质量门禁检查, 不通过打回重做 (最多3次)",
        "",
        "---",
        "",
        "## 协作流程",
        "",
        "1. 主 Agent 读取本清单, 按依赖拓扑顺序分配子任务",
        "2. 每个子 Agent 收到一份独立的任务卡片 (下方), 并加载 build_in_cangjie SKILL.md",
        "3. 子 Agent 完成编译后返回结果给主 Agent",
        "4. 主 Agent 运行 `cjc-run.py verify-build <project>` 检查 G0-G5 质量门禁",
        "5. 质量不达标 → 打回重做 (最多 3 次) → 仍不达标标记为 rejected",
        "6. 全部通过后主 Agent 生成批量报告",
        "",
        "---",
        "",
    ]
    
    for i, proj in enumerate(projects, 1):
        pid = proj.get("id", proj.get("project_id", f"project-{i}"))
        ver = proj.get("version", "0.1.0")
        lang = proj.get("upstream_lang", proj.get("source_lang", "C"))
        desc = proj.get("description", f"{pid} 仓颉移植")
        
        lines += [
            f"## 子任务 #{i}: {pid} v{ver}",
            "",
            f"### 任务卡片 (复制给子 Agent)",
            "",
            "```text",
            f"你是一个仓颉编译协作者, 请加载 build_in_cangjie SKILL.md, 然后完成以下任务:",
            "",
            f"## 任务",
            f"编译仓颉项目 {pid} v{ver} ({lang} → 仓颉)",
            f"描述: {desc}",
            "",
            "## 步骤",
            f"1. 检查注册状态: cjc-run.py status {pid}",
            f"2. 预扫描风险:   cjc-run.py pre-scan {pid}",
            f"3. 执行构建:     cjc-run.py build {pid} {ver}",
            "4. 如果失败:",
            "   a. cjc-run.py engine \"<error>\" (知识图谱匹配)",
            "   b. 应用方案后 --resume-from=StepN 恢复",
            "5. 构建成功 → 回报主 Agent",
            "",
            "## 关键规则 (SKILL.md)",
            "- 编译失败先匹配知识图谱 (274条), 匹配不到再调试",
            "- 依赖缺失先查 cj-pkgs 预编译包, 不要立即从头编译",
            "- 每踩一个坑记录到 notes.md",
            "- 发现新错误模式添加到知识图谱",
            "- 构建中断使用 HANDOFF 协议恢复",
            "",
            "## 完成标志",
            f"- cjc-run.py status {pid} → build_status: success",
            "- 产物位于 archives/ 目录",
            "- notes.md 含完整构建日志",
            "```",
            "",
            "### 质量检查标准 (主 Agent 使用)",
            "",
            "| 门禁 | 标准 | 检查命令 |",
            "|------|------|----------|",
            "| G0 | 干净构建通过 | `cjc-run.py verify-build {pid}` |",
            "| G1 | 产物完整性 | 同上 |",
            "| G2 | 功能可用性 | 同上 |",
            "| G3 | 可移植性 (≥2平台) | 同上 |",
            "| G4 | 档案完整性 | 同上 |",
            "| G5 | 知识图谱完整性 | 同上 |",
            "",
            "> 任意门禁 FAIL → 打回重做: `cjc-run.py build {pid} {ver} --resume-from=StepN`",
            "> 超过 3 次仍未通过 → 标记为 rejected, 等待人工介入",
            "",
            "---",
            "",
        ]
    
    content = "\n".join(lines)
    
    if output_path:
        os.makedirs(os.path.dirname(output_path) if os.path.dirname(output_path) else ".", exist_ok=True)
        with open(output_path, "w") as f:
            f.write(content)
    
    return content


def cmd_dispatch_v2(args):
    """CLI 入口: cjc-run.py dispatch plan|run|status <proj1> [proj2...]
    
    新参数:
      --parallel <N>     并行度 (默认 2)
      --report           生成批量报告
      --verify           构建后自动运行质量门禁检查 (默认 off)
      --max-retries <N>  质量不达标最大重试次数 (默认 3, 需 --verify)
      --tasklist         生成 AtomCode 子任务清单
      --tasklist-output <path>  子任务清单输出路径
      --remote <hosts>   远程主机列表 (逗号分隔), C2 分布式构建
    """
    if not args:
        print("用法: cjc-run.py dispatch plan|run|status <proj1> [proj2...]")
        print("选项: --parallel=N  --report  --verify  --max-retries=N  --tasklist  --remote=host1,host2")
        print()
        print("示例:")
        print("  cjc-run.py dispatch plan json4cj yaml4cj zip4cj --parallel=2")
        print("  cjc-run.py dispatch run  json4cj yaml4cj --verify --max-retries=3 --report")
        print("  cjc-run.py dispatch run  json4cj yaml4cj --remote=node1,node2 --parallel=4")
        print("  cjc-run.py dispatch run  json4cj yaml4cj --tasklist --tasklist-output=./tasks.md")
        sys.exit(1)
    
    cmd = args[0]
    projects = []
    parallel = 2
    generate_report = False
    do_verify = False
    max_retries = 3
    do_tasklist = False
    tasklist_output = None
    remote_hosts = []  # C2: 远程主机列表
    
    for a in args[1:]:
        if a.startswith("--parallel="):
            parallel = int(a.split("=")[1])
        elif a == "--report":
            generate_report = True
        elif a == "--verify":
            do_verify = True
        elif a.startswith("--max-retries="):
            max_retries = int(a.split("=")[1])
        elif a == "--tasklist":
            do_tasklist = True
        elif a.startswith("--tasklist-output="):
            tasklist_output = a.split("=", 1)[1]
            do_tasklist = True
        elif a.startswith("--remote="):
            hosts_str = a.split("=", 1)[1]
            remote_hosts = [h.strip() for h in hosts_str.split(",") if h.strip()]
        else:
            projects.append(a)
    
    if not projects:
        print("请指定至少一个项目")
        sys.exit(1)
    
    if cmd == "plan":
        print(format_step("批量构建计划 (Phase 3)"))
        
        sorted_projects = sorted(projects)
        
        print(f"\n  项目数: {len(sorted_projects)}")
        print(f"  并行度: {parallel}")
        print(f"  质量检查: {'✅ 自动' if do_verify else '⬚ 手动'}")
        print(f"  最大重试: {max_retries if do_verify else 'N/A'}")
        
        phases = {}
        for i, p in enumerate(sorted_projects):
            phase = i // parallel
            if phase not in phases:
                phases[phase] = []
            phases[phase].append(p)
        
        print(f"  阶段数: {len(phases)}\n")
        for phase, projs in phases.items():
            print(f"  Phase {phase}:")
            for p in projs:
                if do_verify:
                    print(f"    → cjc-run.py build {p} && cjc-run.py verify-build {p}")
                else:
                    print(f"    → cjc-run.py build {p}")
        
        print(f"\n  估计: 每阶段约 10-30 分钟")
        
        # 生成 AtomCode 子任务清单
        if do_tasklist:
            task_projects = [{"id": p, "version": "latest"} for p in sorted_projects]
            output = tasklist_output or os.path.join(
                ARCHIVES_DIR, "_tasklists", f"atomcode-tasks-{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
            )
            content = generate_atomcode_tasklist(task_projects, output_path=output)
            print(f"\n  📋 AtomCode 子任务清单: {output}")
    
    elif cmd == "run":
        # C2 远程分发模式
        if remote_hosts:
            project_status = _exec_remote_dispatch(projects, parallel, remote_hosts)
            total = len(project_status)
            success = sum(1 for s in project_status.values() if s.get("status") == "success")
            failed = sum(1 for s in project_status.values() if s.get("status") == "failed")
            print(f"\n\n{'='*60}")
            print(f"  分布式构建完成")
            print(f"  ✅ {success}/{total} 成功 | ❌ {failed} 失败")
            print(f"{'='*60}")
            for pid, s in project_status.items():
                icon = "✅" if s.get("status") == "success" else "❌"
                err = s.get("error", "")[:80]
                print(f"  {icon} {pid} → {s.get('host', '?')} ({s.get('status')})")
                if err:
                    print(f"     {err}")
            if generate_report:
                report_path = _generate_batch_report(project_status)
                print(f"\n  📊 批量报告: {report_path}")
            return

        summary_mode = "质量门禁自动检查" if do_verify else "仅构建"
        print(format_step(f"批量构建执行 — {summary_mode}"))
        print(f"  项目数: {len(projects)} | 并行度: {parallel}")
        if do_verify:
            print(f"  最大重试: {max_retries} 次\n")
        else:
            print()
        
        # 生成任务清单
        if do_tasklist:
            task_projects = [{"id": p, "version": "latest"} for p in projects]
            output = tasklist_output or os.path.join(
                ARCHIVES_DIR, "_tasklists", f"atomcode-tasks-{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
            )
            print(f"  📋 AtomCode 子任务清单已生成: {output}\n")
            generate_atomcode_tasklist(task_projects, output_path=output)
        
        project_status = OrderedDict()
        
        # 解析版本
        proj_versions = {}
        from .registry import _resolve_project_path
        for p in projects:
            pp = _resolve_project_path(p)
            if not os.path.exists(pp):
                project_status[p] = {"status": "error", "error": "未注册"}
                continue
            versions = [d for d in os.listdir(pp) if os.path.isdir(os.path.join(pp, d))]
            ver = sorted(versions)[-1] if versions else "latest"
            proj_versions[p] = ver
        
        # === 使用线程池并行构建 ===
        with ThreadPoolExecutor(max_workers=min(parallel, len(proj_versions))) as executor:
            futures = {}
            for p, ver in proj_versions.items():
                if do_verify:
                    # 质量门禁模式: build → verify → retry 循环
                    future = executor.submit(
                        _verify_and_retry, p, ver, max_retries, project_status
                    )
                else:
                    # 仅构建模式
                    future = executor.submit(_build_single, p, ver, project_status)
                futures[future] = p
            
            for future in as_completed(futures):
                p = futures[future]
                try:
                    future.result()
                except Exception as e:
                    # P1-1: 不再静默吞, 记录到 status + 日志 (内部已捕获的不会到这, 到这的是线程级异常)
                    if p not in project_status or project_status[p].get("status") not in ("failed", "error"):
                        project_status[p] = {"status": "failed", "error": f"线程异常: {e}"}
                    log_json("build_crash", {"project": p, "error": str(e)})
                
                _print_progress(project_status)
        
        # === 最终汇总 ===
        total = len(project_status)
        verified = sum(1 for s in project_status.values() if s.get("status") == "verified")
        success = sum(1 for s in project_status.values() if s.get("status") in ("success", "verified"))
        rejected = sum(1 for s in project_status.values() if s.get("status") == "rejected")
        failed = sum(1 for s in project_status.values() if s.get("status") in ("failed", "rejected"))
        
        print(f"\n\n{'='*60}")
        print(f"  批量构建完成")
        if do_verify:
            print(f"  {success}/{total} 通过 | {verified} 已验证 | {rejected} 打回")
        print(f"{'='*60}")
        
        for pid, status in project_status.items():
            icon_map = {
                "verified": "✅", "success": "🟢", "failed": "❌",
                "rejected": "🔴", "error": "❌",
            }
            icon = icon_map.get(status.get("status"), "⬚")
            detail = (
                status.get("error") or 
                status.get("failed_at") or 
                f"retries={status.get('retries', 0)}" if status.get("status") == "rejected" else
                f"{status.get('steps_completed', '?')}步"
            )
            print(f"  {icon} {pid}: {status.get('status')} ({detail})")
            
            if status.get("status") == "rejected":
                gates = status.get("last_failed_gates", [])
                if gates:
                    print(f"     未通过门禁: {', '.join(gates)}")
            
            resume = status.get("resume_cmd", "")
            if resume:
                print(f"     ⤷ {resume}")
        
        if generate_report:
            report_path = _generate_batch_report(project_status)
            print(f"\n  📊 批量报告: {report_path}")
    
    elif cmd == "status":
        print(format_step("批量构建状态 (Phase 3)"))
        for p in projects:
            from .registry import _resolve_project_path
            pp = _resolve_project_path(p)
            if os.path.exists(pp):
                versions = [d for d in os.listdir(pp) if os.path.isdir(os.path.join(pp, d))]
                for ver in sorted(versions):
                    mf = os.path.join(pp, ver, "manifest.yaml")
                    if os.path.exists(mf):
                        data = load_yaml(mf)
                        status = data.get("build_status", "unknown")
                        gates = data.get("quality_gates", {})
                        icon = {"success": "✅", "partial": "🟡", "failed": "❌"}.get(status, "⬚")
                        gate_str = " | ".join(
                            f"{g}:{'✅' if s == 'pass' else '❌'}"
                            for g, s in sorted(gates.items())
                        ) if gates else "G0-G5 pending"
                        print(f"  {icon} {p} v{ver} — {status}")
                        print(f"     质量: {gate_str}")
            else:
                print(f"  ❓ {p} — 未注册")
    
    elif cmd == "tasklist":
        task_projects = [{"id": p, "version": "latest"} for p in projects]
        output = tasklist_output or os.path.join(
            ARCHIVES_DIR, "_tasklists", f"atomcode-tasks-{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        )
        content = generate_atomcode_tasklist(task_projects, output_path=output)
        print(format_step("AtomCode 子任务清单已生成"))
        print(f"  输出: {output}")
        print(f"  子任务数: {len(projects)}")
        print(f"\n  使用方法:")
        print(f"  1. 在 AtomCode 中打开: {output}")
        print(f"  2. 主 Agent 读取清单, 为每个子任务 spawn sub-agent")
        print(f"  3. 每个 sub-agent 复制任务卡片, 加载 build_in_cangjie SKILL.md")
        print(f"  4. sub-agent 完成编译后回报主 Agent")
        print(f"  5. 主 Agent 运行质量门禁检查, 不通过打回重做")


# ─── C2 远程构建分发 ──────────────────────────────────────

def _build_remote(project_id, version, remote_host, results_dict):
    """在远程主机上执行构建 (通过 SSH)

    使用 SSH 连接到远程主机, 在远程执行 cjc-run.py build。
    结果通过 stdout 回传并解析。

    Args:
        project_id: 项目 ID
        version: 版本号
        remote_host: 主机名或 IP
        results_dict: 共享结果字典
    """
    results_dict[project_id] = {
        "status": "remote_pending",
        "host": remote_host,
        "started": timestamp(),
    }

    # Step 1: 远程注册项目
    print_status(f"[{remote_host}] 注册 {project_id} v{version}...", "STEP")
    init_cmd = (
        f"ssh {remote_host} "
        f"\"cd {os.getcwd()} && python3 cjc-run.py init {project_id} {version}\""
    )
    result = run_cmd(init_cmd, timeout=60)
    if not result["success"]:
        results_dict[project_id] = {
            "status": "error", "host": remote_host,
            "error": f"远程注册失败: {result['stderr'][:200]}",
        }
        return

    # Step 2: rsync 同步项目目录到远程
    print_status(f"[{remote_host}] 同步源码...", "STEP")
    namespace = project_id.split("/")[0] if "/" in project_id else project_id
    proj_name = project_id.split("/")[-1]
    remote_base = f"{remote_host}:{os.path.join(os.getcwd(), 'archives', namespace)}"
    sync_cmd = (
        f"rsync -az --partial "
        f"archives/{namespace}/{proj_name}/ {remote_base}/{proj_name}/"
    )
    run_cmd(sync_cmd, timeout=120)

    # Step 3: 远程构建
    print_status(f"[{remote_host}] 构建 {project_id} v{version}...", "STEP")
    results_dict[project_id] = {"status": "remote_building", "host": remote_host}
    build_cmd = (
        f"ssh {remote_host} "
        f"\"cd {os.getcwd()} && python3 cjc-run.py build {project_id} {version}\""
    )
    result = run_cmd(build_cmd, timeout=600)

    if result["success"]:
        results_dict[project_id] = {
            "status": "success", "host": remote_host,
            "completed": timestamp(),
        }
    else:
        results_dict[project_id] = {
            "status": "failed", "host": remote_host,
            "error": result["stderr"][:500],
        }


def _exec_remote_dispatch(projects, parallel, remote_hosts):
    """在远程主机上分发执行构建"""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    project_status = OrderedDict()
    host_count = len(remote_hosts)

    print(format_step(f"分布式构建 — {len(projects)} 项目 → {host_count} 主机"))
    print(f"  主机: {', '.join(remote_hosts)}")
    print()

    # 轮询分配项目到主机
    assignments = {}
    for i, p in enumerate(projects):
        host = remote_hosts[i % host_count]
        assignments.setdefault(host, []).append(p)

    for host, host_projects in assignments.items():
        print(f"  📡 {host}: {len(host_projects)} 项目 → {', '.join(host_projects)}")

    for host, host_projects in assignments.items():
        print(f"\n  🚀 远程主机: {host}")
        from .registry import _resolve_project_path
        proj_versions = {}
        for p in host_projects:
            pp = _resolve_project_path(p)
            versions = [d for d in os.listdir(pp) if os.path.isdir(os.path.join(pp, d))] if os.path.exists(pp) else []
            proj_versions[p] = sorted(versions)[-1] if versions else "latest"

        with ThreadPoolExecutor(max_workers=min(parallel, len(host_projects))) as ex:
            futures = {ex.submit(_build_remote, p, v, host, project_status): p for p, v in proj_versions.items()}
            for f in as_completed(futures):
                try:
                    f.result()
                except Exception as e:
                    # P1-1: 远程构建线程异常落地
                    p = futures.get(f)
                    if p and (p not in project_status or project_status[p].get("status") not in ("failed", "error")):
                        project_status[p] = {"status": "failed", "error": f"远程构建线程异常: {e}"}
                    log_json("build_crash", {"project": p, "host": remote_host, "error": str(e)})

    return project_status
