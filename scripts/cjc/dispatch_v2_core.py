"""cjc/dispatch_v2_core.py - Phase 3 增强版批量调度: 策略族+远程分发 (拆分阶段3: 自 dispatch_v2.py 拆出)"""
import os, sys, json, time, shlex, re
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import OrderedDict
from datetime import datetime

from .config import ARCHIVES_DIR, BUILD_STEPS
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import load_yaml, save_yaml
from .cmd import run_cmd
from .topology import topology_sort

# 拆分自 dispatch_v2.py 的模块 (G1 拆分)
from .dispatch_executor import _build_single, _verify_single, _verify_and_retry
from .dispatch_report import _generate_batch_report, generate_atomcode_tasklist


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


# ─── Strategy 策略族 (P1-a 设计模式拆分): 各策略接收共享 ctx dict, 仅负责本子命令业务逻辑 ───

def _run_plan(ctx: dict) -> None:
    """plan 策略: 打印批量构建计划 + 阶段分组 + 可选 tasklist"""
    projects = ctx["projects"]
    parallel = ctx["parallel"]
    do_verify = ctx["do_verify"]
    max_retries = ctx["max_retries"]
    do_tasklist = ctx["do_tasklist"]
    tasklist_output = ctx["tasklist_output"]

    print(format_step("批量构建计划 (Phase 3)"))
    sorted_projects = sorted(projects)
    print(f"\n  项目数: {len(sorted_projects)}")
    print(f"  并行度: {parallel}")
    print(f"  贪量检查: {'✅ 自动' if do_verify else '⬚ 手动'}")
    print(f"  最大重试: {max_retries if do_verify else 'N/A'}")

    phases = {}
    for i, p in enumerate(sorted_projects):
        phase = i // parallel
        phases.setdefault(phase, []).append(p)

    print(f"  阶段数: {len(phases)}\n")
    for phase, projs in phases.items():
        print(f"  Phase {phase}:")
        for p in projs:
            if do_verify:
                print(f"    → cjc-run.py build {p} && cjc-run.py verify-build {p}")
            else:
                print(f"    → cjc-run.py build {p}")
    print(f"\n  估计: 每阶段约 10-30 分钟")

    if do_tasklist:
        task_projects = [{"id": p, "version": "latest"} for p in sorted_projects]
        output = tasklist_output or os.path.join(
            ARCHIVES_DIR, "_tasklists", f"atomcode-tasks-{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        )
        generate_atomcode_tasklist(task_projects, output_path=output)
        print(f"\n  📋 AtomCode 子任务清单: {output}")


def _run_run(ctx: dict) -> None:
    """run 策略: ThreadPoolExecutor 并行构建 + 可选质量门禁 + 可选远程分发"""
    projects = ctx["projects"]
    parallel = ctx["parallel"]
    do_verify = ctx["do_verify"]
    max_retries = ctx["max_retries"]
    generate_report = ctx["generate_report"]
    remote_hosts = ctx["remote_hosts"]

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
    print(f"  最大重试: {max_retries} 次\n" if do_verify else "")

    if ctx["do_tasklist"]:
        task_projects = [{"id": p, "version": "latest"} for p in projects]
        output = ctx["tasklist_output"] or os.path.join(
            ARCHIVES_DIR, "_tasklists", f"atomcode-tasks-{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        )
        print(f"  📋 AtomCode 子任务清单已生成: {output}\n")
        generate_atomcode_tasklist(task_projects, output_path=output)

    project_status = OrderedDict()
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

    with ThreadPoolExecutor(max_workers=min(parallel, len(proj_versions))) as executor:
        futures = {}
        for p, ver in proj_versions.items():
            if do_verify:
                future = executor.submit(_verify_and_retry, p, ver, max_retries, project_status)
            else:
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

    icon_map = {"verified": "✅", "success": "🟢", "failed": "❌", "rejected": "🔴", "error": "❌"}
    for pid, status in project_status.items():
        icon = icon_map.get(status.get("status"), "⬚")
        detail = (
            status.get("error") or status.get("failed_at") or
            (f"retries={status.get('retries', 0)}" if status.get("status") == "rejected"
             else f"{status.get('steps_completed', '?')}步")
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


def _run_status(ctx: dict) -> None:
    """status 策略: 查询各项目各版本的构建状态 + 门禁"""
    projects = ctx["projects"]
    from .registry import _resolve_project_path

    print(format_step("批量构建状态 (Phase 3)"))
    for p in projects:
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


def _run_tasklist(ctx: dict) -> None:
    """tasklist 策略: 仅生成 AtomCode 子任务清单 (不触发构建)"""
    projects = ctx["projects"]
    task_projects = [{"id": p, "version": "latest"} for p in projects]
    output = ctx["tasklist_output"] or os.path.join(
        ARCHIVES_DIR, "_tasklists", f"atomcode-tasks-{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
    )
    generate_atomcode_tasklist(task_projects, output_path=output)
    print(format_step("AtomCode 子任务清单已生成"))
    print(f"  输出: {output}")
    print(f"  子任务数: {len(projects)}")
    print(f"\n  使用方法:")
    print(f"  1. 在 AtomCode 中打开: {output}")
    print(f"  2. 主 Agent 读取清单, 为每个子任务 spawn sub-agent")
    print(f"  3. 每个 sub-agent 复制任务卡片, 加载 build_in_cangjie SKILL.md")
    print(f"  4. sub-agent 完成编译后回报主 Agent")
    print(f"  5. 主 Agent 运行质量门禁检查, 不通过打回重做")


# Strategy 共享 ctx 字段: cmd/projects/parallel/generate_report/do_verify/
# max_retries/do_tasklist/tasklist_output/remote_hosts (详见 cmd_dispatch_v2 构造)
# 注: dispatch_executor._build_single 的 ctx 同名但异构, 见其模块头注释。


# 策略注册表: 子命令名 → 策略函数 (Strategy 模式核心)
# 与 driver._STEP_HANDLERS 同范式, 但策略不经装饰器, 由本表显式登记
_DISPATCH_STRATEGIES = {
    "plan": _run_plan,
    "run": _run_run,
    "status": _run_status,
    "tasklist": _run_tasklist,
}


# ─── C2 远程构建分发 ──────────────────────────────────────

# 远程主机名白名单: 仅允许 DNS 标签 + IPv4 + user@host 形式
# 禁止 /、空格、以 - 开头 (防 ssh 选项注入如 -oProxyCommand=...)
_REMOTE_HOST_RE = re.compile(r"^[A-Za-z0-9._-]+(@[A-Za-z0-9._-]+)?$")


def _validate_remote_host(remote_host):
    """校验远程主机名, 拒绝含 shell 元字符或 ssh 选项注入的特征。

    shlex.quote 无法防御 ssh 客户端层的选项注入 (remote_host="-oProxyCommand=evil"
    会被 shlex.split 拆成独立 argv, ssh 当作选项解释), 必须白名单校验。
    """
    if not remote_host or not _REMOTE_HOST_RE.match(remote_host):
        raise ValueError(f"非法远程主机名 (仅允许 字母/数字/./_/-/@): {remote_host!r}")
    if remote_host.startswith("-"):
        raise ValueError(f"远程主机名不能以 - 开头 (ssh 选项注入风险): {remote_host!r}")
    return remote_host


def _build_remote(project_id: str, version: str, remote_host, results_dict) -> None:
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

    # P1-1 命令注入防御:
    #   - remote_host 白名单校验 (防 ssh 选项注入 -oProxyCommand=...)
    #   - project_id/version/cwd 用 shlex.quote 转义 (远端 shell 安全分词)
    #   - ssh 远端命令是单字符串, 由远端登录 shell 解释, 必须转义每个用户可控字段
    try:
        _validate_remote_host(remote_host)
    except ValueError as e:
        results_dict[project_id] = {
            "status": "error", "host": remote_host,
            "error": f"远程主机名校验失败: {e}",
        }
        return

    cwd_q = shlex.quote(os.getcwd())
    pid_q = shlex.quote(project_id)
    ver_q = shlex.quote(version)
    host_q = shlex.quote(remote_host)

    # Step 1: 远程注册项目
    print_status(f"[{remote_host}] 注册 {project_id} v{version}...", "STEP")
    remote_init = f"cd {cwd_q} && python3 cjc-run.py init {pid_q} {ver_q}"
    init_cmd = f"ssh {host_q} {shlex.quote(remote_init)}"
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
    # namespace/proj_name 源自 project_id, 同样需防注入; 路径段用 quote 转义
    ns_q = shlex.quote(namespace)
    pn_q = shlex.quote(proj_name)
    local_src = os.path.join("archives", namespace, proj_name, "")  # 本地侧 rsync 路径
    remote_dst = f"{remote_host}:{os.path.join(os.getcwd(), 'archives', namespace, proj_name, '')}"
    sync_cmd = (
        f"rsync -az --partial "
        f"{shlex.quote(local_src)} {shlex.quote(remote_dst)}"
    )
    run_cmd(sync_cmd, timeout=120)

    # Step 3: 远程构建
    print_status(f"[{remote_host}] 构建 {project_id} v{version}...", "STEP")
    results_dict[project_id] = {"status": "remote_building", "host": remote_host}
    remote_build = f"cd {cwd_q} && python3 cjc-run.py build {pid_q} {ver_q}"
    build_cmd = f"ssh {host_q} {shlex.quote(remote_build)}"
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

    if host_count == 0:
        print_status("未指定远程主机，跳过分发", "WARN")
        return project_status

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
                        log_json("build_crash", {"project": p, "host": host, "error": str(e)})

    return project_status
