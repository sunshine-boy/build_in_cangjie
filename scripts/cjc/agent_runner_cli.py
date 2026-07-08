"""cjc/agent_runner_cli.py — AI Agent 协作框架 v2: CLI 入口 (拆分阶段3: 自 agent_runner.py 拆出)

机械拆分自 agent_runner.py L208-414 (cmd_agent)。
下游 `from cjc.agent_runner import cmd_agent` (cjc-run.py) 经壳 re-export 透传不变。
依赖 agent_runner_core 的 execute_and_report/_gen_dsl/_gen_magic_cli_prompt/
_gen_aceharness_workflow_step + agent_task 的 _list_tasks/_task_path +
agent_spawn/agent_collect 的函数 + agent_topology 的 _show_agent_topology。
"""
import os
import sys
import json

from .config import ARCHIVES_DIR
from .utils import print_status, format_step
from .io_helpers import save_text
from .agent_task import _list_tasks, _task_path
from .agent_spawn import generate_subagent_context, _format_context_as_prompt
from .agent_collect import collect_and_check, _super_collect
from .agent_topology import _show_agent_topology
from .agent_runner_core import (
    execute_and_report, _gen_dsl, _gen_magic_cli_prompt, _gen_aceharness_workflow_step,
)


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
        print("                          [task=build|review|adapt] 任务类型 (默认build)")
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
