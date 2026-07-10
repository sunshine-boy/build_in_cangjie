"""cjc/atomgit_api.py — Git/PR 操作 (编排入口)

拆出:
  - atomgit_git.py: _require_git_repo / git_create_branch / git_stage_project /
                    git_get_user_info / git_commit / git_push
  - atomgit_pr.py:  parse_remote_owner_repo / format_pr_body / create_pull_request
"""

import os
from datetime import datetime
from typing import Optional, Dict, Any

from .config import PROJECT_ROOT
from .utils import print_status, format_step, timestamp, log_json
from .cmd import run_cmd

# ─── 从子模块导入 ─────────────────────────────────────────
from .atomgit_git import (
    _require_git_repo, git_get_current_branch, git_create_branch,
    git_stage_project, git_get_user_info, git_commit, git_push,
)
from .atomgit_pr import (
    parse_remote_owner_repo, format_pr_body, create_pull_request,
    ATOMGIT_TOKEN,
)


PROJECT_GIT_DIR = os.path.join(PROJECT_ROOT, ".git")


def submit_and_pr(
    project_id: str, version: str = "latest",
    draft: bool = False, branch_name: str = "",
    commit_message: str = "", pr_title: str = "", pr_body: str = "",
    knowledge_new: int = 0, rework_count: int = 0,
    clean_branch: bool = True, skip_pr: bool = False,
) -> Dict[str, Any]:
    """一条命令完成: 创建分支 → 暂存 → 提交 → 推送 → 创建 PR"""
    short_name = project_id.split("/")[-1]
    branch = branch_name or f"feat/{short_name}-{version}"

    print(format_step(f"🚀 全自动提交: {project_id} v{version}"))
    print(f"  分支: {branch}")
    print(f"  {'草稿 PR' if draft else '正式 PR'} {'(仅推送)' if skip_pr else ''}\n")

    if not os.path.exists(PROJECT_GIT_DIR):
        return {"success": False, "step": "check", "error": "非 git 仓库",
                "branch": "", "commit_sha": None, "pr_url": None}

    status_result = run_cmd("git status --porcelain", cwd=PROJECT_ROOT, capture=True)
    status_out = status_result.get("stdout", "").strip() if status_result["success"] else ""

    # Step 2: 创建分支
    print(format_step("Step 1/5: 创建功能分支"))
    br_result = git_create_branch(branch)
    if not br_result["success"]:
        return {"success": False, "step": "create_branch", "error": br_result["error"],
                "branch": branch, "commit_sha": None, "pr_url": None}
    print()

    # Step 3: 暂存
    print(format_step("Step 2/5: 暂存项目产物"))
    stage_result = git_stage_project(project_id, version)
    if not stage_result["success"] and status_out:
        print_status("未暂存任何文件 (项目可能无变更)", "WARN")
    print()

    # Step 4: 提交
    print(format_step("Step 3/5: 提交变更"))
    commit_result = git_commit(project_id, version, message=commit_message,
                               knowledge_new=knowledge_new, rework_count=rework_count)
    if not commit_result["success"]:
        return {"success": False, "step": "commit", "error": commit_result["error"],
                "branch": branch, "commit_sha": None, "pr_url": None}
    commit_sha = commit_result.get("commit_sha")
    print()

    # Step 5: 推送
    print(format_step("Step 4/5: 推送到远程"))
    push_result = git_push(branch)
    if not push_result["success"]:
        return {"success": False, "step": "push", "error": push_result["error"],
                "branch": branch, "commit_sha": commit_sha, "pr_url": None}
    print()

    # Step 6: 创建 PR
    pr_url = None
    if not skip_pr:
        print(format_step("Step 5/5: 创建 Pull Request"))
        title = pr_title or f"feat: build {project_id} {version}"
        body = pr_body
        if not body:
            try:
                from .io_helpers import load_yaml
                from .registry import _resolve_project_path
                proj_path = _resolve_project_path(project_id)
                ver_path = os.path.join(proj_path, version)
                manifest_path = os.path.join(ver_path, "manifest.yaml")
                gates = {}
                if os.path.exists(manifest_path):
                    m = load_yaml(manifest_path)
                    gates = m.get("quality_gates", {})
                    stored_rework = m.get("rework_count", rework_count)
                    if rework_count == 0 and stored_rework:
                        rework_count = stored_rework
                body = format_pr_body(project_id, version, gates,
                                      rework_count=rework_count, knowledge_new=knowledge_new)
            except Exception as e:
                log_json("submit_pr_body_warn", {"project": project_id, "error": str(e)})
                body = f"## 构建概要\n- 项目: {project_id}\n- 版本: {version}"

        if not ATOMGIT_TOKEN:
            print_status("未设置 AtomGit Token, 跳过 PR 创建 (推送已完成)", "WARN")
        else:
            pr_result = create_pull_request(title=title, head=branch, base="main",
                                            body=body, draft=draft)
            if pr_result["success"]:
                pr_url = pr_result.get("html_url") or pr_result.get("pr_url", "")
                print(f"\n  ✅ PR 创建成功!")
                if pr_url:
                    print(f"  🔗 {pr_url}")
                if pr_result.get("pr_number"):
                    print(f"  # PR #{pr_result['pr_number']}")
            else:
                print_status(f"PR 创建失败: {pr_result.get('error', '')}", "WARN")
        print()

    print(f"\n{'═' * 60}")
    print(f"  ✅ {'全部完成' if not skip_pr and pr_url else '提交完成'}")
    print(f"  🌿 分支: {branch}")
    if commit_sha:
        print(f"  📍 提交: {commit_sha[:12]}")
    if pr_url:
        print(f"  🔗 PR:   {pr_url}")
    if clean_branch and pr_url:
        print(f"  💡 合并后清理: git checkout main && git branch -d {branch}")
    print(f"{'═' * 60}")

    return {
        "success": True, "step": "complete", "error": None,
        "branch": branch, "commit_sha": commit_sha, "pr_url": pr_url,
    }