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
from .agent_collect import collect_and_check, _super_collect, spot_check_and_report
from .agent_topology import _show_agent_topology
from .agent_runner_core import (
    execute_and_report, _gen_dsl, _gen_magic_cli_prompt, _gen_aceharness_workflow_step,
)
from .atomgit_api import (
    create_pull_request, format_pr_body, parse_remote_owner_repo,
    ATOMGIT_TOKEN,
    git_create_branch, git_stage_project, git_commit, git_push,
    git_get_current_branch, git_get_user_info,
    submit_and_pr,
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
      pr-create <project> <version>             创建 PR (AtomGit API)
               [--title=...] [--body=...] [--head=...] [--base=main]
               [--draft] [--from-gates]         从构建结果自动生成 PR
      submit <project> <version>                全自动: branch→add→commit→push→PR
              [--draft] [--skip-pr] [--branch=...]
              [--message=...] [--rework=N] [--knowledge=N]
      git-branch <branch>                       创建并切换到功能分支
      git-stage <project> [version]             暂存项目构建产物
      git-commit <project> [version]             提交 (Conventional Commits)
      git-push [branch]                         推送到远程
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
        print("           [--spot-check]                         汇总后自动执行 Phase 4 抽检")
        print("  cjc-run.py agent spot-check [task-id...]        仅执行 Phase 4 抽检 (防谎报)")
        print("  cjc-run.py agent status                          子任务状态总览 (v2)")
        print("  cjc-run.py agent topology                        Agent 拓扑可视化视图 (v2)")
        print("  cjc-run.py agent memory [stats|recall|list]       Agent 记忆持久化 (B3)")
        print("  cjc-run.py agent super-collect                    跨分区超级汇总 (B4 多主Agent)")
        print("  cjc-run.py agent pr-create <project> <version>    创建 PR (AtomGit API)")
        print("           [--from-gates] [--draft] [--title=...] [--head=...]")
        print("  cjc-run.py agent submit <project> <version>       全自动: branch→add→commit→push→PR")
        print("           [--draft] [--skip-pr] [--branch=...] [--message=...]")
        print("  cjc-run.py agent git-branch <branch>              创建并切换到功能分支")
        print("  cjc-run.py agent git-stage <project> [version]    暂存项目构建产物")
        print("  cjc-run.py agent git-commit <project> [version]   提交 (Conventional Commits)")
        print("  cjc-run.py agent git-push [branch]                推送到远程")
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

        # --spot-check: 汇总后自动执行 Phase 4 抽检
        if spot_check and report["status"] == "completed":
            print(f"\n  {'═' * 60}")
            print(f"  🔍 --spot-check 触发 Phase 4 抽检")
            print(f"  {'═' * 60}")
            spot_result = spot_check_and_report(collect_report=report, auto_falsification=True)
            if spot_result["falsified"] > 0:
                print(f"\n  ❌ 发现 {spot_result['falsified']} 项谎报，需执行打回重做 (Phase 5)")
                print(f"  打回命令:")
                for f in spot_result["falsification_list"]:
                    print(f"    {f['rework_cmd']}")

    elif subcmd == "spot-check":
        task_ids = rest if rest else None
        print(format_step("Phase 4 主Agent独立抽检"))
        result = spot_check_and_report(task_ids=task_ids, auto_falsification=True)
        if result["status"] == "completed":
            if result["falsified"] > 0:
                print(f"\n  ❌ 发现 {result['falsified']} 项谎报")
            else:
                print(f"\n  ✅ 全部抽检通过，子Agent自报可信")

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

    elif subcmd == "pr-create":
        if not rest or rest[0] == "--help":
            print("用法: cjc-run.py agent pr-create <project> <version>")
            print("  [--title=...]  [--body=...]  [--head=...]  [--base=main]")
            print("  [--draft]  [--from-gates]              从构建结果自动生成 PR")
            print()
            print("示例:")
            print("  cjc-run.py agent pr-create c/colorama4cj 1.0.0 --from-gates")
            print("  cjc-run.py agent pr-create m/markdown4cj 1.0.0 --draft")
            print("  cjc-run.py agent pr-create d/dashu4cj 0.4.4 --title=\"fix: ...\" --head=fix/xxx")
            print()
            print("环境变量:")
            print("  CJC_ATOMGIT_TOKEN   — AtomGit 访问令牌 (必填)")
            print("  GITCODE_ACCESS_TOKEN — 备用令牌")
            print("  Token 可在 https://atomgit.com/personal_access_tokens 生成")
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

        # 自动生成标题
        if not title:
            title = f"feat: build {project_id} {version}"

        # 自动生成 head 分支
        if not head:
            head = f"feat/{short_name}-{version}"

        # --from-gates: 从构建结果自动填充 PR 正文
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
            print("  Token 可在 https://atomgit.com/personal_access_tokens 生成")
            sys.exit(1)

        result = create_pull_request(
            title=title, head=head, base=base,
            body=body, draft=draft,
        )

        if result["success"]:
            html_url = result.get("html_url") or result.get("pr_url", "")
            print(f"\n  ✅ PR 创建成功!")
            if html_url:
                print(f"  🔗 {html_url}")
            if result.get("pr_number"):
                print(f"  # PR #{result['pr_number']}")
            print(f"\n  💡 等待 CI 通过后由主编合并")
        else:
            print_status(f"PR 创建失败: {result.get('error', '未知错误')}", "ERROR")
            sys.exit(1)

    # ─── Git 本地操作 ──────────────────────────────────────────
    elif subcmd == "git-branch":
        if not rest or rest[0] == "--help":
            print("用法: cjc-run.py agent git-branch <branch_name>")
            print("  创建并切换到功能分支")
            print("  示例: cjc-run.py agent git-branch feat/colorama4cj-1.0.0")
            sys.exit(0)
        branch_name = rest[0]
        result = git_create_branch(branch_name)
        if result["success"]:
            print_status(f"已切换到分支: {branch_name}", "OK")
        else:
            print_status(f"分支切换失败: {result.get('error', '')}", "ERROR")

    elif subcmd == "git-stage":
        if not rest or rest[0] == "--help":
            print("用法: cjc-run.py agent git-stage <project> [version]")
            print("  暂存项目构建产物 (archives/ + knowledge/)")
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

    elif subcmd == "git-commit":
        if not rest or rest[0] == "--help":
            print("用法: cjc-run.py agent git-commit <project> [version]")
            print("  [--message=...]  [--knowledge=N]  [--rework=N]")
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

    elif subcmd == "git-push":
        if rest and rest[0] == "--help":
            print("用法: cjc-run.py agent git-push [branch]")
            print("  推送到远程 origin (默认当前分支)")
            sys.exit(0)
        branch = rest[0] if rest else ""
        result = git_push(branch)
        if not result["success"]:
            print_status(f"推送失败: {result.get('error', '')}", "ERROR")
            sys.exit(1)

    # ─── 全自动提交: branch → add → commit → push → PR ─────────
    elif subcmd == "submit":
        if not rest or rest[0] == "--help":
            print("用法: cjc-run.py agent submit <project> <version> [选项]")
            print()
            print("一条命令完成: 创建分支 → 暂存 → 提交 → 推送 → 创建 PR")
            print()
            print("选项:")
            print("  --draft                  创建草稿 PR")
            print("  --skip-pr                仅 add→commit→push, 跳过 PR")
            print("  --branch=<name>          自定义分支名 (默认 feat/<short-name>-<version>)")
            print("  --message=<msg>          自定义 commit message")
            print("  --pr-title=<title>       自定义 PR 标题")
            print("  --pr-body=<body>         自定义 PR 正文")
            print("  --knowledge=<N>          新增知识图谱条目数")
            print("  --rework=<N>             打回重做次数")
            print()
            print("示例:")
            print("  cjc-run.py agent submit c/colorama4cj 1.0.0")
            print("  cjc-run.py agent submit m/markdown4cj 1.0.0 --draft")
            print("  cjc-run.py agent submit d/dashu4cj 0.4.4 --skip-pr --rework=2")
            print()
            print("环境变量:")
            print("  CJC_ATOMGIT_TOKEN — 如需自动创建 PR 需设置此令牌")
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
            project_id=project_id,
            version=version,
            draft=draft,
            skip_pr=skip_pr,
            branch_name=branch_name,
            commit_message=commit_message,
            pr_title=pr_title,
            pr_body=pr_body,
            knowledge_new=knowledge_new,
            rework_count=rework_count,
        )

        if not result["success"]:
            failed_step = result.get("step", "?")
            print_status(f"提交中断于 {failed_step}: {result.get('error', '')}", "ERROR")
            # 提供恢复建议
            branch = result.get("branch", "")
            sha = result.get("commit_sha", "")
            pr_url = result.get("pr_url", "")
            if branch and sha:
                print(f"  💡 推送可能已完成, 检查: git push origin {branch}")
            if pr_url:
                print(f"  💡 PR 可能已创建: {pr_url}")
            sys.exit(1)

    else:
        print(f"未知子命令: {subcmd}")
        sys.exit(1)
