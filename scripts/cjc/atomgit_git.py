"""cjc/atomgit_git.py — Git 本地操作 (拆分自 atomgit_api.py)

拆出自 atomgit_api.py:
  - _require_git_repo / git_get_current_branch / git_create_branch
  - git_stage_project / git_get_user_info / git_commit / git_push
"""

import os
import re
import json
from datetime import datetime
from typing import Optional, Tuple, Dict, Any, List

from .config import PROJECT_ROOT
from .utils import print_status, format_step, timestamp, log_json
from .cmd import run_cmd


PROJECT_GIT_DIR = os.path.join(PROJECT_ROOT, ".git")


def _require_git_repo():
    """确保当前在 git 仓库中, 否则退出"""
    if not os.path.exists(PROJECT_GIT_DIR):
        print_status("当前目录不是 git 仓库", "ERROR")
        return False
    return True


def git_get_current_branch() -> str:
    """获取当前 git 分支名"""
    result = run_cmd("git rev-parse --abbrev-ref HEAD", cwd=PROJECT_ROOT, capture=True)
    if result["success"]:
        return result.get("stdout", "main").strip()
    return ""


def git_create_branch(branch_name: str) -> Dict[str, Any]:
    """创建并切换到新功能分支"""
    if not _require_git_repo():
        return {"success": False, "error": "非 git 仓库", "branch": ""}
    current = git_get_current_branch()
    if current == branch_name:
        print_status(f"已在分支 {branch_name}, 跳过创建", "INFO")
        return {"success": True, "error": None, "branch": branch_name}
    check = run_cmd(f"git rev-parse --verify {branch_name}", cwd=PROJECT_ROOT, capture=True)
    if check["success"]:
        cmd = f"git checkout {branch_name}"
    else:
        run_cmd("git checkout main", cwd=PROJECT_ROOT, capture=True)
        cmd = f"git checkout -b {branch_name}"
    result = run_cmd(cmd, cwd=PROJECT_ROOT, capture=True, timeout=15)
    if not result["success"]:
        return {"success": False, "error": result.get("stderr", ""), "branch": branch_name}
    print_status(f"切换到分支: {branch_name}", "OK")
    return {"success": True, "error": None, "branch": branch_name}


def git_stage_project(project_id: str, version: str = "latest") -> Dict[str, Any]:
    """暂存项目的构建产物及相关文件"""
    if not _require_git_repo():
        return {"success": False, "error": "非 git 仓库", "staged_files": []}
    letter = project_id.split("/")[0] if "/" in project_id else project_id[0].lower()
    proj_name = project_id.split("/")[-1]
    targets = [
        f"archives/{letter}/{proj_name}/",
        f"knowledge/graph/draft/",
        f"knowledge/graph/index.tsv",
    ]
    staged = []
    for t in targets:
        full_path = os.path.join(PROJECT_ROOT, t)
        if os.path.exists(full_path):
            result = run_cmd(f"git add {t}", cwd=PROJECT_ROOT, capture=True, timeout=10)
            if result["success"]:
                staged.append(t)
                print_status(f"  已暂存: {t}", "OK")
    if not staged:
        return {"success": False, "error": "无文件可暂存", "staged_files": []}
    return {"success": True, "error": None, "staged_files": staged}


def git_get_user_info() -> Dict[str, str]:
    """获取 git 用户信息"""
    result_name = run_cmd("git config user.name", cwd=PROJECT_ROOT, capture=True)
    result_email = run_cmd("git config user.email", cwd=PROJECT_ROOT, capture=True)
    return {
        "name": result_name.get("stdout", "").strip() if result_name["success"] else "",
        "email": result_email.get("stdout", "").strip() if result_email["success"] else "",
    }


def git_commit(project_id: str, version: str = "latest",
               message: str = "", knowledge_new: int = 0,
               rework_count: int = 0) -> Dict[str, Any]:
    """提交构建产物到当前分支"""
    if not _require_git_repo():
        return {"success": False, "error": "非 git 仓库", "commit_sha": ""}
    short_name = project_id.split("/")[-1]
    if not message:
        msg = f"feat: build {project_id} {version}"
        parts = []
        if knowledge_new:
            parts.append(f"知识图谱新增 {knowledge_new} 条")
        if rework_count:
            parts.append(f"打回重做 {rework_count} 次")
        if parts:
            msg += f"\n\n- {chr(10).join('- ' + p for p in parts)}"
        message = msg
    result = run_cmd(f"git commit -m {shlex.quote(message)}",
                     cwd=PROJECT_ROOT, capture=True, timeout=15)
    if result["success"]:
        sha = result.get("stdout", "").strip()[:40]
        print_status(f"提交成功: {sha}", "OK")
        return {"success": True, "commit_sha": sha, "error": None}
    stderr = result.get("stderr", "")
    if "nothing to commit" in stderr:
        print_status("无变更可提交", "INFO")
        return {"success": True, "commit_sha": "", "error": None}
    return {"success": False, "commit_sha": "", "error": stderr}


def git_push(branch: str = "") -> Dict[str, Any]:
    """推送到远程 origin"""
    if not _require_git_repo():
        return {"success": False, "error": "非 git 仓库"}
    if not branch:
        branch = git_get_current_branch()
    if not branch:
        return {"success": False, "error": "无法获取当前分支"}
    result = run_cmd(f"git push origin {branch}", cwd=PROJECT_ROOT, capture=True, timeout=60)
    if result["success"]:
        print_status(f"推送成功: origin/{branch}", "OK")
        return {"success": True, "error": None}
    return {"success": False, "error": result.get("stderr", "")}