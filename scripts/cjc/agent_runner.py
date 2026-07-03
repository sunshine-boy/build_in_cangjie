"""
cjc/agent_runner.py — AI Agent 协作框架 (v2)
==============================================
v2 新增: 主Agent → 子Agent 委派编译协作框架

工作流:
  主Agent
    ├─ agent spawn <project> <version>    # 创建子Agent上下文（含技能注入）
    ├─ agent dispatch <proj1> <proj2>...  # 并行委派给子Agent
    ├─ agent report <project> <version>   # 子Agent上报构建结果
    ├─ agent collect <task-id>...         # 主Agent汇总检查质量
    └─ agent status                       # 查看所有子任务状态

与 AtomCode 的协作协议:
  1. 主Agent 调用 `cjc-run.py agent spawn <project>` 生成子Agent上下文
  2. 子Agent 加载生成的 SKILL 上下文 + CangjieSkills 动态技能
  3. 子Agent 执行 `cjc-run.py build && verify-build`
  4. 子Agent 调用 `cjc-run.py agent report` 返回结构化结果
  5. 主Agent 调用 `cjc-run.py agent collect` 汇总并检查 G0-G5
  6. 不满足 → 打回重做 (触发 --rework)
"""

import os
import sys
import json
import uuid
from datetime import datetime
from collections import OrderedDict

from .config import ARCHIVES_DIR, GRAPH_DIR, BUILD_STEPS
from .utils import print_status, format_step, timestamp, load_yaml, save_yaml, save_text, load_text, log_json


# ─── 子Agent 任务状态存储 ─────────────────────────────────────

_TASKS_DIR = os.path.join(ARCHIVES_DIR, "_agent_tasks")


def _task_path(task_id):
    return os.path.join(_TASKS_DIR, f"{task_id}.json")


def _ensure_tasks_dir():
    os.makedirs(_TASKS_DIR, exist_ok=True)


def _list_tasks():
    """列出所有子Agent任务"""
    if not os.path.isdir(_TASKS_DIR):
        return []
    tasks = []
    for fn in sorted(os.listdir(_TASKS_DIR)):
        if fn.endswith(".json"):
            try:
                data = json.loads(load_text(os.path.join(_TASKS_DIR, fn)))
                tasks.append(data)
            except Exception:
                continue
    return tasks


def _agent_task_summary():
    """收集所有子Agent任务的汇总信息, 供 dashboard/CLI 使用

    返回:
        dict: {
            "total": int,
            "by_status": {"success": N, "failed": N, ...},
            "by_project": {project_id: status},
            "gates_passed": {gate: pass_count},
            "nodes": [{"id", "project", "status", "gates", ...}, ...],
            "last_dispatch": timestamp or None,
        }
    """
    tasks = _list_tasks()
    if not tasks:
        return {
            "total": 0, "by_status": {}, "by_project": {},
            "gates_passed": {}, "nodes": [], "last_dispatch": None,
        }

    from collections import Counter
    by_status = Counter()
    by_project = {}
    gates_passed = Counter()
    gates_total = Counter()
    nodes = []
    latest_ts = ""

    for t in tasks:
        status = t.get("status", "unknown")
        by_status[status] += 1

        proj = t.get("project", "?")
        ver = t.get("version", "?")
        ts = t.get("timestamp", "")
        by_project[f"{proj} v{ver}"] = status
        if ts > latest_ts:
            latest_ts = ts

        gates = t.get("quality", {}).get("gates", {})
        for gk, gv in gates.items():
            gates_total[gk] += 1
            if gv == "pass":
                gates_passed[gk] += 1

        # 构建强化的节点信息
        node = {
            "id": t.get("task_id", "")[:16],
            "project": proj,
            "version": ver,
            "status": status,
            "build_ok": t.get("build", {}).get("success", False),
            "gates": gates,
            "rework_needed": t.get("rework", {}).get("needed", False),
            "timestamp": ts,
        }
        nodes.append(node)

    return {
        "total": len(tasks),
        "by_status": dict(by_status),
        "by_project": by_project,
        "gates_passed": dict(gates_passed),
        "gates_total": dict(gates_total),
        "nodes": nodes,
        "last_dispatch": latest_ts or None,
    }


# ─── 生成子Agent上下文 ────────────────────────────────────────

def generate_subagent_context(project_id, version, task_type="build"):
    """为子Agent生成编译任务上下文（含 SKILL 注入）

    这是主Agent委派子Agent的核心函数。
    输出一个包含 SKILL 规则、CangjieSkills 动态技能、项目信息的 JSON 上下文。

    Args:
        project_id: 项目标识
        version: 版本号
        task_type: build / test / verify / package

    Returns:
        dict: 子Agent上下文（可直接序列化为 JSON 传给子Agent）
    """
    from .registry import _resolve_project_path
    from .platform import detect_platform

    ver_path = os.path.join(_resolve_project_path(project_id), version)
    manifest_path = os.path.join(ver_path, "manifest.yaml")

    manifest = {}
    if os.path.exists(manifest_path):
        manifest = load_yaml(manifest_path)

    # 加载 SKILL.md
    skill_path = os.path.join(os.path.dirname(GRAPH_DIR), "SKILL.md")
    skill_content = ""
    if os.path.exists(skill_path):
        with open(skill_path, "r") as f:
            skill_content = f.read()

    # 动态解析技能 (v2)
    resolved_skills = {}
    try:
        from .skills_manager import resolve_skill_for_task
        resolved_skills = resolve_skill_for_task(project_id, task_type)
    except ImportError:
        pass

    # 平台信息
    plat = detect_platform()

    # ─── B3 Agent 记忆注入: 回顾相似项目的历史经验 ─────────
    context["memory"] = {"available": False, "count": 0}
    try:
        from .agent_memory import inject_memory_to_context
        context = inject_memory_to_context(context, project_id, top_k=5)
    except Exception as e:
        log_json("error", {"phase": "agent_spawn", "action": "inject_memory", "project": project_id, "error": str(e)})
        print_status(f"Agent 记忆注入失败 (不影响 spawn): {e}", "WARN")

    # 生成子Agent上下文
    context = {
        "task": {
            "project": project_id,
            "version": version,
            "task_type": task_type,
            "created_at": timestamp(),
        },
        "environment": {
            "platform": plat["name"],
            "arch": plat["arch"],
            "cangjie_version": plat.get("cangjie_version", "unknown"),
        },
        "manifest": {
            "build_status": manifest.get("build_status", "registered"),
            "cangjie_version": manifest.get("cangjie_version", "1.0.5"),
            "quality_gates": manifest.get("quality_gates", {}),
        },
        "skills": {
            "skill_md": skill_content[:5000],  # SKILL.md 铁律
            "cangjie_skills": resolved_skills.get("skill_contents", {}),
            "resolved_skills": resolved_skills.get("resolved_skills", []),
        },
        "protocol": {
            "version": "2.0",
            "iron_rules": [
                "R1: 必须通过 cjc-run.py build 执行，禁止手动 cjpm build",
                "R2: 编译失败时先匹配知识图谱 (cjc-run.py engine)",
                "R3: 每踩一个坑必须记录到 notes.md",
                "R8: 所有对外发布的产物必须通过 G0-G5 质量门禁",
                "R10: 构建中断后使用 --resume-from=StepN 恢复",
                "R15: 每次提交前必须通过 workflow-check",
            ],
            "quality_gates": ["G0", "G1", "G2", "G3", "G4", "G5"],
            "completion_protocol": "子Agent完成后必须调用 cjc-run.py agent report <project> <version> 上报结果",
        },
        "workflow": {
            "steps": list(BUILD_STEPS.keys()),
            "build_cmd": f"cjc-run.py build {project_id} {version}",
            "verify_cmd": f"cjc-run.py verify-build {project_id} {version}",
            "finish_cmd": f"cjc-run.py finish {project_id} {version} success",
            "engine_cmd": 'cjc-run.py engine "<error message>"',
        },
    }

    return context


def _format_context_as_prompt(context):
    """将子Agent上下文格式化为 AtomCode 可用的 Prompt"""
    task = context["task"]
    env = context["environment"]
    manifest = context["manifest"]
    protocol = context["protocol"]
    workflow = context["workflow"]

    lines = [
        f"# 子Agent编译任务 — {task['project']} v{task['version']}",
        "",
        f"## 任务信息",
        f"- 项目: {task['project']}",
        f"- 版本: {task['version']}",
        f"- 类型: {task['task_type']}",
        f"- 创建时间: {task['created_at']}",
        "",
        f"## 环境",
        f"- 平台: {env['platform']} ({env['arch']})",
        f"- 仓颉版本: {env['cangjie_version']}",
        f"- 当前状态: {manifest.get('build_status', 'registered')}",
        "",
        "## 铁律 (不可违背)",
    ]
    for rule in protocol["iron_rules"]:
        lines.append(f"- **{rule}**")
    lines += [
        "",
        "## 执行步骤",
        f"1. 构建: `{workflow['build_cmd']}`",
        f"2. 验证: `{workflow['verify_cmd']}`",
        f"3. 错误匹配: `{workflow['engine_cmd']}`",
        f"4. 收尾: `{workflow['finish_cmd']}`",
        "",
        "## 完成协议",
        f"构建完成后，必须执行:",
        f"  cjc-run.py agent report {task['project']} {task['version']}",
        "",
        "## 已注入技能",
    ]
    for skill_name in context["skills"].get("resolved_skills", []):
        lines.append(f"- {skill_name}")
    if context["skills"].get("cangjie_skills"):
        for sname, sdata in context["skills"]["cangjie_skills"].items():
            lines.append(f"  - {sdata.get('title', sname)}")
    lines += [
        "",
        "---",
        f"*由主Agent于 {timestamp()} 委派*",
    ]
    return "\n".join(lines)


# ─── 子Agent执行并上报 ────────────────────────────────────────

def execute_and_report(project_id, version, task_type="build"):
    """子Agent执行编译并上报结果 (异步模式)

    子Agent调用此函数完成工作流:
      1. 执行 build 管线
      2. 执行 verify-build (含 G5)
      3. 生成结构化结果 JSON
      4. 保存到 _agent_tasks/ 目录供主Agent collect

    Returns:
        dict: 结构化结果
    """
    _ensure_tasks_dir()

    print(format_step(f"子Agent执行: {project_id} v{version} ({task_type})"))

    # Step 1: 执行构建
    print_status("[1/3] 执行构建管线...", "STEP")
    build_success = True
    build_error = ""
    try:
        from .driver import cmd_build
        cmd_build([project_id, version])
    except SystemExit as e:
        build_success = e.code == 0 if e.code is not None else False
        build_error = f"构建异常退出: code={e.code}"
    except Exception as e:
        build_success = False
        build_error = str(e)

    # Step 2: 执行质量门禁验证 (含 G5)
    print_status("[2/3] 执行质量门禁...", "STEP")
    gate_results = {}
    verify_success = False
    verify_error = ""

    try:
        from .verify import run_verify
        from .registry import _resolve_project_path

        ver_path = os.path.join(_resolve_project_path(project_id), version)
        manifest_path = os.path.join(ver_path, "manifest.yaml")
        manifest = load_yaml(manifest_path) if os.path.exists(manifest_path) else {}

        gate_results = run_verify(project_id, version, ver_path, manifest, check_g5=True)

        # 更新 manifest
        manifest["quality_gates"] = {k: v.get("status") if isinstance(v, dict) else v
                                      for k, v in gate_results.items()}
        manifest["quality_gates_detail"] = gate_results
        manifest["last_verified_at"] = timestamp()
        if os.path.exists(manifest_path):
            save_yaml(manifest_path, manifest)

        all_pass = all(
            isinstance(v, dict) and v.get("status") == "pass"
            or v == "pass"
            for v in gate_results.values()
        )
        verify_success = all_pass

        if not all_pass:
            failed = []
            for gk, gv in gate_results.items():
                s = gv.get("status") if isinstance(gv, dict) else gv
                if s != "pass":
                    failed.append(f"{gk}={s}")
            verify_error = "; ".join(failed)

    except Exception as e:
        verify_success = False
        verify_error = str(e)

    # Step 3: 生成结构化结果
    print_status("[3/3] 生成结果报告...", "STEP")
    task_id = f"{project_id.replace('/', '_')}-{version}-{datetime.now().strftime('%Y%m%d%H%M%S')}"

    result = {
        "task_id": task_id,
        "project": project_id,
        "version": version,
        "task_type": task_type,
        "status": "success" if verify_success else "failed",
        "build": {
            "success": build_success,
            "error": build_error if not build_success else "",
        },
        "quality": {
            "success": verify_success,
            "error": verify_error if not verify_success else "",
            "gates": {
                gk: gv.get("status") if isinstance(gv, dict) else gv
                for gk, gv in gate_results.items()
            },
            "gates_detail": {
                gk: gv.get("detail", {}) if isinstance(gv, dict) else {}
                for gk, gv in gate_results.items()
            },
        },
        "rework": {
            "needed": not verify_success,
            "rework_cmd": f"cjc-run.py verify-build {project_id} {version} --rework=3" if not verify_success else "",
        },
        "timestamp": timestamp(),
        "agent": "sub-agent",
    }

    # 保存结果
    save_text(_task_path(task_id), json.dumps(result, ensure_ascii=False, indent=2))

    # ─── B3 Agent 记忆持久化: 记录构建经验 ─────────────
    try:
        from .agent_memory import record_experience
        error_patterns = []
        if build_error:
            error_patterns.append(build_error[:200])
        if verify_error:
            error_patterns.append(verify_error[:200])
        record_experience(
            project_id, version,
            build_success=verify_success,
            error_patterns=error_patterns,
            gate_results=gate_results,
        )
    except Exception as e:
        log_json("error", {"phase": "agent_report", "action": "record_experience", "project": project_id, "error": str(e)})
        print_status(f"Agent 经验记录失败 (不影响产物): {e}", "WARN")

    print_status(f"子Agent完成: {project_id} v{version}", "OK" if verify_success else "ERROR")
    print(f"  Task ID: {task_id}")
    if not verify_success:
        print(f"  问题: {verify_error}")
        print(f"  打回: {result['rework']['rework_cmd']}")

    return result


# ─── 主Agent汇总 ──────────────────────────────────────────────

def collect_and_check(task_ids=None, auto_rework=True):
    """主Agent汇总子Agent结果，检查质量，打回不合格项

    Args:
        task_ids: 要汇总的 task_id 列表 (None = 汇总所有)
        auto_rework: 是否自动标记打回

    Returns:
        dict: 汇总报告
    """
    _ensure_tasks_dir()
    tasks = _list_tasks()

    if task_ids:
        tasks = [t for t in tasks if t.get("task_id") in task_ids]

    if not tasks:
        print_status("无子Agent任务可汇总", "WARN")
        return {"status": "empty", "tasks": []}

    print(format_step(f"主Agent汇总: {len(tasks)} 个子Agent结果"))
    print(f"\n{'─' * 60}")

    # 汇总统计
    total = len(tasks)
    passed = sum(1 for t in tasks if t.get("status") == "success")
    failed = sum(1 for t in tasks if t.get("status") == "failed")
    rework_needed = sum(1 for t in tasks if t.get("rework", {}).get("needed"))

    print(f"  总计: {total} | ✅ 通过: {passed} | ❌ 失败: {failed} | 🔄 需打回: {rework_needed}")
    print()

    # 逐项检查
    summary_lines = ["# 主Agent质量汇总报告", "",
                     f"**生成时间**: {timestamp()}", "",
                     f"| 项目 | 版本 | 构建 | G0 | G1 | G2 | G3 | G4 | G5 | 总评 |",
                     f"|------|------|:----:|:--:|:--:|:--:|:--:|:--:|:--:|:----:|"]

    rework_list = []

    for t in tasks:
        proj = t.get("project", "?")
        ver = t.get("version", "?")
        build_ok = t.get("build", {}).get("success", False)
        gates = t.get("quality", {}).get("gates", {})

        g0 = gates.get("G0", "?")
        g1 = gates.get("G1", "?")
        g2 = gates.get("G2", "?")
        g3 = gates.get("G3", "?")
        g4 = gates.get("G4", "?")
        g5 = gates.get("G5", "?")

        # 图表化
        status_icon = "✅" if t.get("status") == "success" else "❌"

        summary_lines.append(
            f"| {proj} | {ver} | {'✅' if build_ok else '❌'} | "
            f"{'✅' if g0=='pass' else '❌' if g0=='fail' else '⬚'} | "
            f"{'✅' if g1=='pass' else '❌' if g1=='fail' else '⬚'} | "
            f"{'✅' if g2=='pass' else '❌' if g2=='fail' else '⬚'} | "
            f"{'✅' if g3=='pass' else '🟡' if g3=='partial' else '⬚'} | "
            f"{'✅' if g4=='pass' else '❌' if g4=='fail' else '⬚'} | "
            f"{'✅' if g5=='pass' else '🟡' if g5=='partial' else '❌' if g5=='fail' else '⏭️'} | "
            f"{status_icon} |"
        )

        # 收集需要打回的项目
        # 规则: G0/G1/G2/G4 任一 fail → 必须打回; G5 fail → 打回; G3 pending 不阻塞
        rework_reasons = []
        if not build_ok:
            rework_reasons.append("构建失败")
        for gk, raw in [("G0", g0), ("G1", g1), ("G2", g2), ("G4", g4)]:
            if raw == "fail":
                rework_reasons.append(f"{gk}未通过")
        if g5 == "fail":
            rework_reasons.append("G5功能完备性不达标 (<50%)")

        if rework_reasons:
            rework_list.append({
                "project": proj,
                "version": ver,
                "reasons": "; ".join(rework_reasons),
                "task_id": t.get("task_id", ""),
                "rework_cmd": f"cjc-run.py verify-build {proj} {ver} --rework=3",
            })

    # 汇总报告
    summary_lines += ["", "## 需要打回的项目", ""]
    if rework_list:
        for r in rework_list:
            summary_lines.append(f"- ❌ {r['project']} v{r['version']}: {r['reasons']}")
            summary_lines.append(f"  打回命令: `{r['rework_cmd']}`")
            summary_lines.append("")
    else:
        summary_lines.append("- 所有项目均通过 ✅")

    summary_lines += ["", "---", f"*由主Agent于 {timestamp()} 汇总*"]

    summary_text = "\n".join(summary_lines)
    print(summary_text)

    # 保存汇总报告
    summary_path = os.path.join(_TASKS_DIR, f"_collect_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md")
    save_text(summary_path, summary_text)
    print(f"\n  汇总报告: {summary_path}")

    # 自动打回标记
    if auto_rework and rework_list:
        print(f"\n{'─' * 60}")
        print(f"  🔄 自动打回 {len(rework_list)} 个不合格项目:")
        for r in rework_list:
            print(f"    ❌ {r['project']} v{r['version']}")
            print(f"       {r['rework_cmd']}")

    return {
        "status": "completed",
        "total": total,
        "passed": passed,
        "failed": failed,
        "rework_needed": len(rework_list),
        "rework_list": rework_list,
        "summary_path": summary_path,
    }


# ─── CLI 命令 ──────────────────────────────────────────────────

def cmd_agent(args):
    """CLI 入口: cjc-run.py agent <subcommand> [options]

    v1 子命令 (向后兼容):
      gen-prompt <project> [version] [task=build]
      gen-dsl <project> [version]
      magic-cli <project> [version]
      aceharness <project> [version]

    v2 子命令 (新增):
      spawn <project> [version] [task=build]    生成子Agent上下文
      dispatch <proj1> [proj2...]               委派子Agent并执行
      report <project> [version]                子Agent结果上报
      collect [task-id...]                      主Agent汇总检查
      status                                    查看所有子任务状态
      topology                                  Agent 拓扑可视化视图
      memory [stats|recall|list]                Agent 记忆持久化 (B3)
      super-collect                             跨分区超级汇总 (B4 多主Agent)
    """
    if not args:
        print("用法:")
        print("  cjc-run.py agent gen-prompt <project> [version]  生成Prompt (v1)")
        print("  cjc-run.py agent gen-dsl <project> [version]     生成DSL (v1)")
        print("  cjc-run.py agent spawn <project> [version]       生成子Agent上下文 (v2)")
        print("  cjc-run.py agent dispatch <proj1> [proj2...]     委派子Agent并行编译 (v2)")
        print("  cjc-run.py agent report <project> [version]      子Agent上报结果 (v2)")
        print("  cjc-run.py agent collect [task-id...]            主Agent汇总检查 (v2)")
        print("  cjc-run.py agent status                          子任务状态总览 (v2)")
        print("  cjc-run.py agent topology                        Agent 拓扑可视化视图 (v2)")
        print("  cjc-run.py agent memory [stats|recall|list]       Agent 记忆持久化 (B3)")
        print("  cjc-run.py agent super-collect                    跨分区超级汇总 (B4 多主Agent)")
        sys.exit(1)

    subcmd = args[0]
    rest = args[1:]

    # ─── v1 向后兼容 ──────────────────────────────────────────
    if subcmd == "gen-prompt":
        project_id = rest[0] if rest else ""
        version = rest[1] if len(rest) > 1 else "latest"
        task_type = "build"
        for a in rest[2:]:
            if a.startswith("task="):
                task_type = a.split("=", 1)[1]
        if not project_id:
            print("请指定项目 ID")
            sys.exit(1)
        prompt = _format_context_as_prompt(
            generate_subagent_context(project_id, version, task_type)
        )
        print(prompt)
        prompt_dir = os.path.join(ARCHIVES_DIR, "_prompts")
        os.makedirs(prompt_dir, exist_ok=True)
        prompt_file = os.path.join(prompt_dir, f"{project_id.replace('/', '_')}-{version}.md")
        save_text(prompt_file, prompt)
        print(f"\n  Prompt 已保存到: {prompt_file}")

    elif subcmd == "gen-dsl":
        project_id = rest[0] if rest else ""
        version = rest[1] if len(rest) > 1 else "latest"
        if not project_id:
            print("请指定项目 ID")
            sys.exit(1)
        dsl = _gen_dsl(project_id, version)
        print(dsl)
        dsl_dir = os.path.join(ARCHIVES_DIR, "_agents")
        os.makedirs(dsl_dir, exist_ok=True)
        dsl_file = os.path.join(dsl_dir, f"{project_id.replace('/', '_')}_agent.cj")
        save_text(dsl_file, dsl)
        print(f"\n  DSL 已保存到: {dsl_file}")

    elif subcmd == "magic-cli":
        prompts = _gen_magic_cli_prompt(rest[0] if rest else "", rest[1] if len(rest) > 1 else "latest")
        print(format_step("Magic-CLI 自然语言触发"))
        for task, prompt in prompts.items():
            print(f"\n  [{task}]")
            print(f"  > {prompt}")

    elif subcmd == "aceharness":
        project_id = rest[0] if rest else ""
        version = rest[1] if len(rest) > 1 else "latest"
        if not project_id:
            print("请指定项目 ID")
            sys.exit(1)
        step = _gen_aceharness_workflow_step(project_id, version)
        print(format_step("ACEHarness 工作流步骤"))
        print(json.dumps(step, ensure_ascii=False, indent=2))

    # ─── v2 子Agent委派框架 ──────────────────────────────────
    elif subcmd == "spawn":
        project_id = rest[0] if rest else ""
        version = "latest"
        task_type = "build"
        for a in rest[1:]:
            if a.startswith("task="):
                task_type = a.split("=", 1)[1]
            elif not a.startswith("--"):
                version = a
        if not project_id:
            print("用法: cjc-run.py agent spawn <project> [version] [task=build]")
            sys.exit(1)
        context = generate_subagent_context(project_id, version, task_type)
        prompt = _format_context_as_prompt(context)

        print(format_step(f"子Agent上下文: {project_id} v{version}"))
        print(prompt)
        print(f"\n{'─' * 60}")
        print(f"  💡 将以上上下文注入到子Agent系统提示后，子Agent即可独立执行编译")

        # 保存上下文 JSON
        ctx_dir = os.path.join(ARCHIVES_DIR, "_agent_contexts")
        os.makedirs(ctx_dir, exist_ok=True)
        ctx_file = os.path.join(ctx_dir, f"{project_id.replace('/', '_')}-{version}.json")
        save_text(ctx_file, json.dumps(context, ensure_ascii=False, indent=2))
        print(f"  📄 上下文 JSON: {ctx_file}")

    elif subcmd == "dispatch":
        if not rest:
            print("用法: cjc-run.py agent dispatch <proj1> [proj2...] [version]")
            sys.exit(1)

        version = "latest"
        projects = []
        for a in rest:
            if a.startswith("version="):
                version = a.split("=", 1)[1]
            else:
                projects.append(a)

        print(format_step(f"主Agent委派: {len(projects)} 个子Agent"))

        results = []
        for proj in projects:
            print(f"\n{'─' * 50}")
            print(f"  🚀 委派子Agent: {proj} v{version}")
            try:
                result = execute_and_report(proj, version)
                results.append(result)
            except Exception as e:
                print_status(f"子Agent {proj} 执行异常: {e}", "ERROR")
                results.append({
                    "project": proj,
                    "version": version,
                    "status": "error",
                    "error": str(e),
                })

        # 自动汇总
        print(f"\n{'=' * 60}")
        print(f"  所有子Agent执行完毕，自动汇总:")
        print(f"{'=' * 60}")
        collect_and_check(auto_rework=True)

    elif subcmd == "report":
        if not rest:
            print("用法: cjc-run.py agent report <project> [version]")
            sys.exit(1)
        project_id = rest[0]
        version = rest[1] if len(rest) > 1 else "latest"
        task_type = "build"
        for a in rest[2:]:
            if a.startswith("task="):
                task_type = a.split("=", 1)[1]

        result = execute_and_report(project_id, version, task_type)
        print(f"\n  结果已保存到: {_task_path(result['task_id'])}")

    elif subcmd == "collect":
        task_ids = rest if rest else None
        report = collect_and_check(task_ids=task_ids, auto_rework=True)
        if report["status"] == "completed":
            print(f"\n  汇总完成: {report['passed']}/{report['total']} 通过, "
                  f"{report['rework_needed']} 个需要打回")

    elif subcmd == "status":
        tasks = _list_tasks()
        if not tasks:
            print_status("无子Agent任务", "INFO")
            return

        print(format_step(f"子Agent任务状态 ({len(tasks)} 个)"))
        print(f"\n  {'Task ID':<40} {'项目':<20} {'状态':<10} {'G5':<6} {'时间':<20}")
        print(f"  {'─'*40} {'─'*20} {'─'*10} {'─'*6} {'─'*20}")
        for t in sorted(tasks, key=lambda x: x.get("timestamp", ""), reverse=True):
            tid = t.get("task_id", "?")[:38]
            proj = t.get("project", "?")
            status = t.get("status", "?")
            gates = t.get("quality", {}).get("gates", {})
            g5 = gates.get("G5", "?")
            ts = t.get("timestamp", "?")
            print(f"  {tid:<40} {proj:<20} {status:<10} {g5:<6} {ts:<20}")

        print(f"\n  💡 使用 cjc-run.py agent collect 汇总检查质量")

    elif subcmd == "topology":
        _show_agent_topology()

    elif subcmd == "memory":
        from .agent_memory import cmd_agent_memory
        cmd_agent_memory(args)

    elif subcmd == "super-collect":
        _super_collect(auto_rework=True)

    else:
        print(f"未知子命令: {subcmd}")
        sys.exit(1)


# ─── B4 多主Agent 协调 ─────────────────────────────────────

# 分区定义: 按项目首字母分组
PARTITIONS = {
    "a-m": (lambda p: p[:1].lower() <= 'm'),
    "n-z": (lambda p: p[:1].lower() > 'm'),
}
PARTITION_NAMES = ["a-m", "n-z"]


def _get_partition(project_id):
    """返回项目所属的分区名 (a-m / n-z)"""
    name = project_id.split("/")[-1]
    for pname, predicate in PARTITIONS.items():
        if predicate(name):
            return pname
    return "a-m"  # 默认


def _partition_tasks(tasks):
    """将任务按分区分组
    
    返回: {"a-m": [tasks], "n-z": [tasks]}
    """
    result = {p: [] for p in PARTITION_NAMES}
    for t in tasks:
        proj = t.get("project", "")
        pname = _get_partition(proj)
        result.setdefault(pname, []).append(t)
    return result


def _list_projects_by_partition(partition=None):
    """列出给定分区的所有注册项目
    
    遍历 archives/ 目录, 按首字母筛选。
    """
    if not os.path.isdir(ARCHIVES_DIR):
        return []

    projects = []
    for ns in sorted(os.listdir(ARCHIVES_DIR)):
        ns_path = os.path.join(ARCHIVES_DIR, ns)
        if not os.path.isdir(ns_path) or ns.startswith(".") or ns == "standard":
            continue
        for proj in sorted(os.listdir(ns_path)):
            if os.path.isdir(os.path.join(ns_path, proj)):
                if partition is None or _get_partition(proj) == partition:
                    projects.append(f"{ns}/{proj}")

    return projects


def _super_collect(auto_rework=True):
    """超级汇总: 跨所有分区的汇总报告
    
    遍历所有分区, 分别汇总并将结果合成为一份全局报告。
    """
    _ensure_tasks_dir()
    tasks = _list_tasks()
    if not tasks:
        print_status("无子Agent任务可汇总", "WARN")
        return {"status": "empty", "tasks": []}

    # 按分区分组
    partitioned = _partition_tasks(tasks)
    all_passed = 0
    all_failed = 0
    all_total = len(tasks)
    all_rework = 0
    all_rework_list = []

    print(format_step(f"🌟 超级汇总 — 跨分区 ({all_total} 个子Agent)"))
    print()

    for pname in PARTITION_NAMES:
        ptasks = partitioned.get(pname, [])
        if not ptasks:
            print(f"  [{pname}] 无任务")
            continue

        passed = sum(1 for t in ptasks if t.get("status") == "success")
        failed = sum(1 for t in ptasks if t.get("status") == "failed")
        rework = sum(1 for t in ptasks if t.get("rework", {}).get("needed"))
        all_passed += passed
        all_failed += failed
        all_rework += rework

        print(f"  📋 分区 [{pname}] — {len(ptasks)} 项目 | ✅ {passed} | ❌ {failed} | 🔄 {rework}")

        # 收集打回清单
        for t in ptasks:
            if t.get("rework", {}).get("needed"):
                all_rework_list.append({
                    "project": t.get("project", "?"),
                    "version": t.get("version", "?"),
                    "task_id": t.get("task_id", ""),
                    "partition": pname,
                })

    # 全局统计
    print(f"\n  {'═' * 50}")
    print(f"  全局: {all_total} 项目 | ✅ {all_passed} | ❌ {all_failed} | 🔄 {all_rework}")
    print(f"  通过率: {all_passed / max(all_total, 1) * 100:.0f}%")
    print(f"  {'═' * 50}")

    # 打回清单
    if all_rework_list:
        print(f"\n  🔄 需打回 ({len(all_rework_list)}):")
        for r in all_rework_list:
            print(f"     [{r['partition']}] ❌ {r['project']} v{r['version']}")
            print(f"       打回: cjc-run.py verify-build {r['project']} {r['version']} --rework=3")

    # 保存汇总报告
    summary_path = os.path.join(
        _TASKS_DIR,
        f"_super_collect_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
    )
    summary_lines = [
        "# 🌟 超级汇总报告",
        "",
        f"**生成时间**: {timestamp()}",
        "",
        f"| 分区 | 项目数 | ✅ 通过 | ❌ 失败 | 🔄 需打回 |",
        f"|------|--------|--------|--------|----------|",
    ]
    for pname in PARTITION_NAMES:
        pt = partitioned.get(pname, [])
        if pt:
            p_pass = sum(1 for t in pt if t.get("status") == "success")
            p_fail = sum(1 for t in pt if t.get("status") == "failed")
            p_rework = sum(1 for t in pt if t.get("rework", {}).get("needed"))
            summary_lines.append(f"| {pname} | {len(pt)} | {p_pass} | {p_fail} | {p_rework} |")
    summary_lines += [
        f"| **总计** | **{all_total}** | **{all_passed}** | **{all_failed}** | **{all_rework}** |",
    ]
    save_text(summary_path, "\n".join(summary_lines))

    print(f"\n  汇总报告: {summary_path}")

    return {
        "status": "completed",
        "total": all_total,
        "passed": all_passed,
        "failed": all_failed,
        "rework_needed": all_rework,
        "rework_list": all_rework_list,
        "partitions": {p: len(partitioned.get(p, [])) for p in PARTITION_NAMES},
    }


# ─── B1 子Agent 拓扑视图 ────────────────────────────────────

def _show_agent_topology():
    """显示子Agent 拓扑树形视图 (主Agent → 子Agent)"""
    summary = _agent_task_summary()
    total = summary["total"]

    if total == 0:
        print_status("无子Agent任务, 拓扑为空", "INFO")
        print("  使用 cjc-run.py agent dispatch <proj1> [proj2...] 启动")
        return

    print(format_step(f"子Agent 拓扑视图 ({total} 个节点)"))

    # 显示汇总仪表盘
    by_status = summary["by_status"]
    n_ok = by_status.get("success", 0)
    n_fail = by_status.get("failed", 0)
    n_total = sum(by_status.values())
    pct = n_ok / max(n_total, 1) * 100

    print(f"\n  {'═' * 60}")
    print(f"  📊 汇总  通过: {n_ok}/{n_total} ({pct:.0f}%)  失败: {n_fail}")
    if summary["last_dispatch"]:
        print(f"           最近调度: {summary['last_dispatch'][:16] if summary['last_dispatch'] else 'N/A'}")
    print(f"  {'═' * 60}")

    # 门禁通过率
    gates_p = summary["gates_passed"]
    gates_t = summary["gates_total"]
    if gates_t:
        print()
        print(f"  🛡️  门禁通过率:")
        for gk in ["G0", "G1", "G2", "G3", "G4", "G5"]:
            p = gates_p.get(gk, 0)
            t = gates_t.get(gk, 1)
            bar = "█" * max(1, int(p / max(t, 1) * 20)) + "░" * (20 - max(1, int(p / max(t, 1) * 20)))
            print(f"     {gk:<4} {bar}  {p}/{t}")

    # 树形拓扑
    print()
    print(f"  🌳 Agent 拓扑树:")
    nodes = summary["nodes"]

    if nodes:
        # 按时间分组 (同一天调度的视为一个会话)
        sessions = {}
        for n in nodes:
            day = n.get("timestamp", "?")[:10]
            sessions.setdefault(day, []).append(n)

        for day_idx, (day, day_nodes) in enumerate(sorted(sessions.items(), reverse=True)[:3]):
            # 主Agent 节点 (每个会话一个)
            if day_idx == 0:
                label = f"会话 {day}"
            else:
                label = f"会话 {day} (历史)"

            print(f"\n     📋 {label}")
            for ni, n in enumerate(day_nodes):
                # 子Agent 节点
                proj = f"{n['project']} v{n['version']}"
                status = n["status"]
                build_ok = n.get("build_ok", False)
                g5 = n.get("gates", {}).get("G5", "?")
                rework = " 🔄" if n.get("rework_needed") else ""

                # 状态图标
                if status == "success":
                    icon = "✅"
                elif status == "failed":
                    icon = "❌"
                elif status == "running":
                    icon = "🔄"
                else:
                    icon = "⬚"

                g5_icon = {"pass": "🟢", "fail": "🔴", "partial": "🟡", "pending": "⏳"}.get(g5, "⬚")

                # 树形连线 (按列对齐)
                branch = "  │  " if ni < len(day_nodes) - 1 else "     "
                connector = "  ├─ " if ni < len(day_nodes) - 1 else "  └─ "

                print(f"     {connector}┌─ {icon} {proj}")
                print(f"     {branch}├─ 状态: {status}{rework}")
                print(f"     {branch}├─ 构建: {'✅ 成功' if build_ok else '❌ 失败'}")
                print(f"     {branch}└─ G5: {g5_icon} {g5}")

    # 说明
    print()
    print(f"  {'─' * 60}")
    print(f"  💡 使用 cjc-run.py agent dispatch 启动新会话")
    print(f"  💡 使用 cjc-run.py agent collect 汇总当前会话")


# ─── v1 向后兼容辅助函数 ──────────────────────────────────────

def _gen_dsl(project_id, version):
    """生成 CangjieMagic DSL (v1 向后兼容)"""
    safe_name = project_id.replace("/", "_").replace("-", "_")

    dsl_code = f'''import magic.dsl.*
import magic.prelude.*
import magic.tool.*

// ============================================================
// build_in_cangjie — {project_id} v{version} 构建 Agent
// 自动生成时间: {timestamp()}
// 依赖: CangjieMagic 1.0.0+
// ============================================================

/// 执行 cjc-run.py 命令的工具
@tool
func cjc_run(args: String): String {{
    let result = Process.run("python3", ["cjc-run.py"] + args.split(" "))
    return result.stdout
}}

/// 注册并初始化项目
@tool
func init_project(): String {{
    return cjc_run("init {project_id} {version}")
}}

/// 执行完整 10 步构建 (支持 --resume-from)
@tool
func build_project(resume_from: String = ""): String {{
    let args = "build {project_id} {version}"
    let cmd = if (resume_from != "") {{ args + " --resume-from=" + resume_from }} else {{ args }}
    return cjc_run(cmd)
}}

/// 匹配错误知识图谱 + RAG CangjieCorpus 兜底
@tool
func match_error(error_msg: String): String {{
    return cjc_run("engine \\"" + error_msg + "\\"")
}}

/// 执行预扫描检查
@tool
func pre_scan_project(): String {{
    return cjc_run("pre-scan {project_id}")
}}

/// 运行 G0-G5 质量门禁
@tool
func verify_project(): String {{
    return cjc_run("verify-build {project_id} {version}")
}}

/// 收尾归档并生成补丁
@tool
func finish_project(status: String = "success"): String {{
    return cjc_run("finish {project_id} {version} " + status)
}}

/// 搜索 CangjieCorpus 官方文档
@tool
func search_docs(query: String): String {{
    return cjc_run("corpus search \\"" + query + "\\"")
}}

/// 自动生成补丁
@tool
func generate_patches(): String {{
    return cjc_run("refresh-patch {project_id} {version} --auto")
}}

/// {project_id} v{version} 构建 Agent
@agent[
    model: "deepseek:deepseek-chat",
    system: "你是 build_in_cangjie 构建 Agent，负责仓颉项目的自动化编译。"
            + "严格按照 10 步构建流程执行。"
            + "编译失败时先使用 match_error 工具查询知识图谱。"
            + "构建中断后使用 --resume-from 恢复。"
            + "完成后必须 verify_project 检查 G0-G5 质量门禁。",
    tools: [init_project, build_project, match_error, pre_scan_project,
            verify_project, finish_project, search_docs, generate_patches],
]
class {safe_name}_BuildAgent {{
    var current_step: Int64 = 0
    var build_status: String = "idle"

    func run() -> String {{
        let result = build_project()
        this.current_step = 10
        this.build_status = "completed"
        return result
    }}
}}
'''
    return dsl_code


def _gen_magic_cli_prompt(project_id, version):
    """生成 Magic-CLI 自然语言触发 (v1 向后兼容)"""
    if not project_id:
        return {"error": "请指定项目 ID"}
    return {
        "build": f"构建 {project_id} v{version}，使用 cjc-run.py build 执行",
        "verify": f"验证 {project_id} v{version} 是否通过 G0-G5 质量门禁",
        "fix-and-retry": f"{project_id} v{version} 构建失败，先匹配引擎再断点恢复",
    }


def _gen_aceharness_workflow_step(project_id, version, step_name="build"):
    """生成 ACEHarness 工作流步骤 (v1 向后兼容)"""
    return {
        "name": step_name,
        "project": project_id,
        "version": version,
        "tool": "build_in_cangjie",
        "commands": [
            f"cjc-run.py build {project_id} {version}",
            f"cjc-run.py verify-build {project_id} {version}",
            f"cjc-run.py finish {project_id} {version} success",
        ],
    }
