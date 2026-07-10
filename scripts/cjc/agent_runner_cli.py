"""cjc/agent_runner_cli.py — Agent CLI 子命令分派器 (精简版)

拆解后: cmd_agent 为薄分派器 (~50行)
拆出:
  - _cmd_agent_v1: gen-prompt / gen-dsl / magic-cli / aceharness
  - _cmd_agent_v2_core: spawn / dispatch / report / collect / spot-check / status / topology / memory / super-collect
  - _cmd_agent_git: pr-create / git-branch / git-stage / git-commit / git-push / submit
"""

import os
import sys
import json

from .config import ARCHIVES_DIR
from .utils import print_status, format_step
from .io_helpers import save_text
from .agent_task import _list_tasks, _task_path
from .agent_spawn import generate_subagent_context, _format_context_as_prompt
from .agent_collect import collect_and_check, _super_collect, spot_check_and_report
from .agent_topology import _show_agent_topology
from .agent_runner_core import (
    _gen_dsl, _gen_magic_cli_prompt, _gen_aceharness_workflow_step,
    execute_and_report,
)
from .atomgit_api import (
    ATOMGIT_TOKEN, create_pull_request, format_pr_body,
    git_create_branch, git_stage_project, git_commit, git_push,
    submit_and_pr,
)


USAGE = """用法:
  cjc-run.py agent gen-prompt <project> [version]  生成Prompt (v1)
  cjc-run.py agent gen-dsl <project> [version]     生成DSL (v1)
  cjc-run.py agent spawn <project> [version]       生成子Agent上下文 (v2)
                          [task=build|review|adapt] 任务类型 (默认build)
  cjc-run.py agent dispatch <proj1> [proj2...]     委派子Agent并行编译 (v2)
  cjc-run.py agent report <project> [version]      子Agent上报结果 (v2)
  cjc-run.py agent collect [task-id...]            主Agent汇总检查 (v2)
           [--spot-check]                         汇总后自动执行 Phase 4 抽检
  cjc-run.py agent spot-check [task-id...]        仅执行 Phase 4 抽检 (防谎报)
  cjc-run.py agent status                          子任务状态总览 (v2)
  cjc-run.py agent topology                        Agent 拓扑可视化视图 (v2)
  cjc-run.py agent memory [stats|recall|list]       Agent 记忆持久化 (B3)
  cjc-run.py agent super-collect                    跨分区超级汇总 (B4 多主Agent)
  cjc-run.py agent pr-create <project> <version>    创建 PR (AtomGit API)
           [--from-gates] [--draft] [--title=...] [--head=...]
  cjc-run.py agent submit <project> <version>       全自动: branch→add→commit→push→PR
           [--draft] [--skip-pr] [--branch=...] [--message=...]
  cjc-run.py agent git-branch <branch>              创建并切换到功能分支
  cjc-run.py agent git-stage <project> [version]    暂存项目构建产物
  cjc-run.py agent git-commit <project> [version]   提交 (Conventional Commits)
  cjc-run.py agent git-push [branch]                推送到远程"""


# ════════════════════════════════════════════════════════════
#  v1 子命令 (向后兼容)
# ════════════════════════════════════════════════════════════

def _cmd_gen_prompt(rest):
    """cjc-run.py agent gen-prompt <project> [version] [task=build]"""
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


def _cmd_gen_dsl(rest):
    """cjc-run.py agent gen-dsl <project> [version]"""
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


def _cmd_magic_cli(rest):
    """cjc-run.py agent magic-cli <project> [version]"""
    prompts = _gen_magic_cli_prompt(rest[0] if rest else "", rest[1] if len(rest) > 1 else "latest")
    print(format_step("Magic-CLI 自然语言触发"))
    for task, prompt in prompts.items():
        print(f"\n  [{task}]")
        print(f"  > {prompt}")


def _cmd_aceharness(rest):
    """cjc-run.py agent aceharness <project> [version]"""
    project_id = rest[0] if rest else ""
    version = rest[1] if len(rest) > 1 else "latest"
    if not project_id:
        print("请指定项目 ID")
        sys.exit(1)
    step = _gen_aceharness_workflow_step(project_id, version)
    print(format_step("ACEHarness 工作流步骤"))
    print(json.dumps(step, ensure_ascii=False, indent=2))


# ════════════════════════════════════════════════════════════
#  v2 子Agent委派框架
# ════════════════════════════════════════════════════════════

def _cmd_spawn(rest):
    """cjc-run.py agent spawn <project> [version] [task=build]"""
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
    ctx_dir = os.path.join(ARCHIVES_DIR, "_agent_contexts")
    os.makedirs(ctx_dir, exist_ok=True)
    ctx_file = os.path.join(ctx_dir, f"{project_id.replace('/', '_')}-{version}.json")
    save_text(ctx_file, json.dumps(context, ensure_ascii=False, indent=2))
    print(f"  📄 上下文 JSON: {ctx_file}")


def _cmd_dispatch(rest):
    """cjc-run.py agent dispatch <proj1> [proj2...] [version]"""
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
            results.append({"project": proj, "version": version, "status": "error", "error": str(e)})
    print(f"\n{'=' * 60}")
    print(f"  所有子Agent执行完毕，自动汇总:")
    print(f"{'=' * 60}")
    collect_and_check(auto_rework=True)


def _cmd_report(rest):
    """cjc-run.py agent report <project> [version]"""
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


def _cmd_collect(rest):
    """cjc-run.py agent collect [task-id...] [--spot-check]"""
    spot_check = False
    task_ids = []
    for a in (rest or []):
        if a == "--spot-check":
            spot_check = True
        elif not a.startswith("--"):
            task_ids.append(a)
    task_ids = task_ids if task_ids else None
    report = collect_and_check(task_ids=task_ids, auto_rework=True)
    if report["status"] == "completed":
        print(f"\n  汇总完成: {report['passed']}/{report['total']} 通过, "
              f"{report['rework_needed']} 个需要打回")
    if spot_check and report["status"] == "completed":
        print(f"\n  {'═' * 60}")
        print(f"  🔍 --spot-check 触发 Phase 4 抽检")
        print(f"  {'═' * 60}")
        spot_result = spot_check_and_report(collect_report=report, auto_falsification=True)
        if spot_result["falsified"] > 0:
            print(f"\n  ❌ 发现 {spot_result['falsified']} 项谎报，需执行打回重做 (Phase 5)")
            for f in spot_result["falsification_list"]:
                print(f"    {f['rework_cmd']}")


def _cmd_spot_check(rest):
    """cjc-run.py agent spot-check [task-id...]"""
    task_ids = rest if rest else None
    print(format_step("Phase 4 主Agent独立抽检"))
    result = spot_check_and_report(task_ids=task_ids, auto_falsification=True)
    if result["status"] == "completed":
        if result["falsified"] > 0:
            print(f"\n  ❌ 发现 {result['falsified']} 项谎报")
        else:
            print(f"\n  ✅ 全部抽检通过，子Agent自报可信")


def _cmd_status():
    """cjc-run.py agent status"""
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


def _cmd_pr_create(rest):
    """cjc-run.py agent pr-create <project> <version> [options]"""
    if not rest or rest[0] == "--help":
        _print_pr_help()
        sys.exit(0)
    project_id = rest[0]
    version = "latest"
    title = ""
    body = ""
    head = ""
    base = "main"
    draft = False
    from_gates = False
    for a in rest[1:]:
        if a.startswith("--title="):
            title = a.split("=", 1)[1]
        elif a.startswith("--body="):
            body = a.split("=", 1)[1]
        elif a.startswith("--head="):
            head = a.split("=", 1)[1]
        elif a.startswith("--base="):
            base = a.split("=", 1)[1]
        elif a == "--draft":
            draft = True
        elif a == "--from-gates":
            from_gates = True
        elif not a.startswith("--"):
            version = a
    short_name = project_id.split("/")[-1]
    if not title:
        title = f"feat: build {project_id} {version}"
    if not head:
        head = f"feat/{short_name}-{version}"
    if from_gates:
        from .registry import _resolve_project_path
        from .io_helpers import load_yaml
        try:
            proj_path = _resolve_project_path(project_id)
            ver_path = os.path.join(proj_path, version)
            manifest_path = os.path.join(ver_path, "manifest.yaml")
            gates = {}
            duration = ""
            rework_count = 0
            if os.path.exists(manifest_path):
                m = load_yaml(manifest_path)
                gates = m.get("quality_gates", {})
                rework_count = m.get("rework_count", 0)
                detail = m.get("quality_gates_detail", {})
                if detail:
                    duration = detail.get("total_duration", "")
            body = format_pr_body(project_id, version, gates, duration, rework_count=rework_count)
        except Exception as e:
            print_status(f"读取构建结果失败: {e}, 使用默认正文", "WARN")
    if not body:
        body = f"## 构建概要\n- 项目: {project_id}\n- 版本: {version}"
    print(format_step(f"创建 PR: {project_id} v{version}"))
    print(f"  标题: {title}")
    print(f"  分支: {head} → {base}")
    print(f"  草稿: {'是' if draft else '否'}")
    if not ATOMGIT_TOKEN:
        print_status("未设置 AtomGit Token", "ERROR")
        print("  请设置环境变量 CJC_ATOMGIT_TOKEN 或 GITCODE_ACCESS_TOKEN")
        sys.exit(1)
    result = create_pull_request(title=title, head=head, base=base, body=body, draft=draft)
    if result["success"]:
        html_url = result.get("html_url") or result.get("pr_url", "")
        print(f"\n  ✅ PR 创建成功!")
        if html_url:
            print(f"  🔗 {html_url}")
        if result.get("pr_number"):
            print(f"  # PR #{result['pr_number']}")
    else:
        print_status(f"PR 创建失败: {result.get('error', '未知错误')}", "ERROR")
        sys.exit(1)


def _print_pr_help():
    """打印 pr-create 帮助信息"""
    print("用法: cjc-run.py agent pr-create <project> <version>")
    print("  [--title=...]  [--body=...]  [--head=...]  [--base=main]")
    print("  [--draft]  [--from-gates]              从构建结果自动生成 PR")
    print("\n示例:")
    print("  cjc-run.py agent pr-create c/colorama4cj 1.0.0 --from-gates")
    print("  cjc-run.py agent pr-create m/markdown4cj 1.0.0 --draft")
    print("\n环境变量:")
    print("  CJC_ATOMGIT_TOKEN — AtomGit 访问令牌 (必填)")
    print("  Token 可在 https://atomgit.com/personal_access_tokens 生成")


def _cmd_git_branch(rest):
    """cjc-run.py agent git-branch <branch_name>"""
    if not rest or rest[0] == "--help":
        print("用法: cjc-run.py agent git-branch <branch_name>")
        print("  示例: cjc-run.py agent git-branch feat/colorama4cj-1.0.0")
        sys.exit(0)
    result = git_create_branch(rest[0])
    if result["success"]:
        print_status(f"已切换到分支: {rest[0]}", "OK")
    else:
        print_status(f"分支切换失败: {result.get('error', '')}", "ERROR")


def _cmd_git_stage(rest):
    """cjc-run.py agent git-stage <project> [version]"""
    if not rest or rest[0] == "--help":
        print("用法: cjc-run.py agent git-stage <project> [version]")
        sys.exit(0)
    project_id = rest[0]
    version = rest[1] if len(rest) > 1 and not rest[1].startswith("--") else "latest"
    result = git_stage_project(project_id, version)
    if result["success"]:
        print_status(f"已暂存 {len(result.get('staged_files', []))} 个路径", "OK")
    elif result.get("staged_files"):
        print_status(f"部分暂存成功: {', '.join(result['staged_files'])}", "WARN")
    else:
        print_status("未暂存任何文件 (项目可能无变更)", "INFO")


def _cmd_git_commit(rest):
    """cjc-run.py agent git-commit <project> [version]"""
    if not rest or rest[0] == "--help":
        print("用法: cjc-run.py agent git-commit <project> [version] [--message=...]")
        sys.exit(0)
    project_id = rest[0]
    version = "latest"
    message = ""
    knowledge_new = 0
    rework_count = 0
    for a in rest[1:]:
        if a.startswith("--message="):
            message = a.split("=", 1)[1]
        elif a.startswith("--knowledge="):
            knowledge_new = int(a.split("=", 1)[1])
        elif a.startswith("--rework="):
            rework_count = int(a.split("=", 1)[1])
        elif not a.startswith("--"):
            version = a
    result = git_commit(project_id, version, message=message,
                        knowledge_new=knowledge_new, rework_count=rework_count)
    if not result["success"]:
        print_status(f"提交失败: {result.get('error', '')}", "ERROR")
        sys.exit(1)


def _cmd_git_push(rest):
    """cjc-run.py agent git-push [branch]"""
    if rest and rest[0] == "--help":
        print("用法: cjc-run.py agent git-push [branch]")
        sys.exit(0)
    branch = rest[0] if rest else ""
    result = git_push(branch)
    if not result["success"]:
        print_status(f"推送失败: {result.get('error', '')}", "ERROR")
        sys.exit(1)


def _cmd_submit(rest):
    """cjc-run.py agent submit <project> <version> [options]"""
    if not rest or rest[0] == "--help":
        _print_submit_help()
        sys.exit(0)
    project_id = rest[0]
    version = "latest"
    draft = False
    skip_pr = False
    branch_name = ""
    commit_message = ""
    pr_title = ""
    pr_body = ""
    knowledge_new = 0
    rework_count = 0
    for a in rest[1:]:
        if a == "--draft":
            draft = True
        elif a == "--skip-pr":
            skip_pr = True
        elif a.startswith("--branch="):
            branch_name = a.split("=", 1)[1]
        elif a.startswith("--message="):
            commit_message = a.split("=", 1)[1]
        elif a.startswith("--pr-title="):
            pr_title = a.split("=", 1)[1]
        elif a.startswith("--pr-body="):
            pr_body = a.split("=", 1)[1]
        elif a.startswith("--knowledge="):
            knowledge_new = int(a.split("=", 1)[1])
        elif a.startswith("--rework="):
            rework_count = int(a.split("=", 1)[1])
        elif not a.startswith("--"):
            version = a
    result = submit_and_pr(
        project_id=project_id, version=version,
        draft=draft, skip_pr=skip_pr,
        branch_name=branch_name, commit_message=commit_message,
        pr_title=pr_title, pr_body=pr_body,
        knowledge_new=knowledge_new, rework_count=rework_count,
    )
    if not result["success"]:
        failed_step = result.get("step", "?")
        print_status(f"提交中断于 {failed_step}: {result.get('error', '')}", "ERROR")
        branch = result.get("branch", "")
        sha = result.get("commit_sha", "")
        pr_url = result.get("pr_url", "")
        if branch and sha:
            print(f"  💡 推送可能已完成, 检查: git push origin {branch}")
        if pr_url:
            print(f"  💡 PR 可能已创建: {pr_url}")
        sys.exit(1)


def _print_submit_help():
    """打印 submit 帮助信息"""
    print("用法: cjc-run.py agent submit <project> <version> [选项]")
    print("\n一条命令完成: 创建分支 → 暂存 → 提交 → 推送 → 创建 PR\n")
    print("选项:")
    print("  --draft                  创建草稿 PR")
    print("  --skip-pr                仅 add→commit→push, 跳过 PR")
    print("  --branch=<name>          自定义分支名")
    print("  --message=<msg>          自定义 commit message")
    print("  --knowledge=<N>          新增知识图谱条目数")
    print("  --rework=<N>             打回重做次数")
    print("\n示例:")
    print("  cjc-run.py agent submit c/colorama4cj 1.0.0")
    print("  cjc-run.py agent submit m/markdown4cj 1.0.0 --draft")


# ════════════════════════════════════════════════════════════
#  主分派器
# ════════════════════════════════════════════════════════════

def cmd_agent(args: list) -> None:
    """CLI 入口: cjc-run.py agent <subcommand> [options]"""
    if not args:
        print(USAGE)
        sys.exit(1)

    subcmd = args[0]
    rest = args[1:]

    # v1 向后兼容
    if subcmd == "gen-prompt":
        _cmd_gen_prompt(rest)
    elif subcmd == "gen-dsl":
        _cmd_gen_dsl(rest)
    elif subcmd == "magic-cli":
        _cmd_magic_cli(rest)
    elif subcmd == "aceharness":
        _cmd_aceharness(rest)
    # v2 子Agent 委派
    elif subcmd == "spawn":
        _cmd_spawn(rest)
    elif subcmd == "dispatch":
        _cmd_dispatch(rest)
    elif subcmd == "report":
        _cmd_report(rest)
    elif subcmd == "collect":
        _cmd_collect(rest)
    elif subcmd == "spot-check":
        _cmd_spot_check(rest)
    elif subcmd == "status":
        _cmd_status()
    elif subcmd == "topology":
        _show_agent_topology()
    elif subcmd == "memory":
        from .agent_memory import cmd_agent_memory
        cmd_agent_memory(args)
    elif subcmd == "super-collect":
        _super_collect(auto_rework=True)
    # Git / PR 操作
    elif subcmd == "pr-create":
        _cmd_pr_create(rest)
    elif subcmd == "git-branch":
        _cmd_git_branch(rest)
    elif subcmd == "git-stage":
        _cmd_git_stage(rest)
    elif subcmd == "git-commit":
        _cmd_git_commit(rest)
    elif subcmd == "git-push":
        _cmd_git_push(rest)
    elif subcmd == "submit":
        _cmd_submit(rest)
    else:
        print(f"未知子命令: {subcmd}")
        sys.exit(1)