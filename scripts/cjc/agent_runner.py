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
import re
import json
import uuid
from datetime import datetime
from collections import OrderedDict

from .config import ARCHIVES_DIR, GRAPH_DIR, BUILD_STEPS
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import load_yaml, save_yaml, save_text, load_text

# ─── P3-3: 从 agent_task 导入任务管理与分区函数 ─────────
# 保持向后兼容: agent_runner._list_tasks 等仍可导入
from .agent_task import (
    _TASKS_DIR,
    _task_path,
    _ensure_tasks_dir,
    _list_tasks,
    _agent_task_summary,
    PARTITIONS,
    PARTITION_NAMES,
    _get_partition,
    _partition_tasks,
    _list_projects_by_partition,
)

# 路由到 agent_topology (G1 拆分)
from .agent_topology import _show_agent_topology

# 路由到 agent_spawn / agent_collect (G1 拆分)
from .agent_spawn import generate_subagent_context, _format_context_as_prompt
from .agent_collect import collect_and_check, _super_collect


# ─── 执行与上报 ─────────────────────────────────────────────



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
        log_json("error", {"phase": "agent_build", "project": project_id, "error": str(e)})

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
        log_json("error", {"phase": "agent_verify", "project": project_id, "error": str(e)})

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
# 常量与函数定义已移至 agent_task.py (P3-3 拆分)


# ─── v1 向后兼容辅助函数 ──────────────────────────────────────

def _gen_dsl(project_id, version):
    """生成 CangjieMagic DSL (v1 向后兼容)

    安全: project_id/version 来自用户输入, 直接拼到 DSL 字面量, 必须白名单过滤
    防止引号/反斜杠/换行/DSL 转义符破坏语法或注入指令 (P2-3)
    """
    # 白名单: 仅允许字母数字下划线点斜杠短横, 长度上限 64, 其余字符替换为下划线
    safe_id = re.sub(r'[^a-zA-Z0-9_./\-]', '_', str(project_id))[:64] or "unnamed"
    safe_ver = re.sub(r'[^a-zA-Z0-9_./\-]', '_', str(version))[:32] or "0.1.0"
    safe_name = re.sub(r'[^a-zA-Z0-9_]', '_', safe_id)  # 类名仅允许标识符字符

    dsl_code = f'''import magic.dsl.*
import magic.prelude.*
import magic.tool.*

// ============================================================
// build_in_cangjie — {safe_id} v{safe_ver} 构建 Agent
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
    return cjc_run("init {safe_id} {safe_ver}")
}}

/// 执行完整 10 步构建 (支持 --resume-from)
@tool
func build_project(resume_from: String = ""): String {{
    let args = "build {safe_id} {safe_ver}"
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
    return cjc_run("pre-scan {safe_id}")
}}

/// 运行 G0-G5 质量门禁
@tool
func verify_project(): String {{
    return cjc_run("verify-build {safe_id} {safe_ver}")
}}

/// 收尾归档并生成补丁
@tool
func finish_project(status: String = "success"): String {{
    return cjc_run("finish {safe_id} {safe_ver} " + status)
}}

/// 搜索 CangjieCorpus 官方文档
@tool
func search_docs(query: String): String {{
    return cjc_run("corpus search \\"" + query + "\\"")
}}

/// 自动生成补丁
@tool
func generate_patches(): String {{
    return cjc_run("refresh-patch {safe_id} {safe_ver} --auto")
}}

/// {safe_id} v{safe_ver} 构建 Agent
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
