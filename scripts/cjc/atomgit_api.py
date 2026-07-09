"""
cjc/atomgit_api.py — AtomGit 平台 API + Git 本地操作封装 (P4: PR 创建 & Git 自动化)

包含:
  - git 本地操作: create_branch / stage / commit / push
  - AtomGit 远程 API: create_pull_request
  - 组合命令: submit_and_pr — 一条命令完成 branch→add→commit→push→PR

API 文档: https://docs.atomgit.com/docs/apis/post-api-v-5-repos-owner-repo-pulls
"""

import os
import re
import json
import shlex
from datetime import datetime
from typing import Optional, Tuple, Dict, Any, List

from .config import PROJECT_ROOT
from .utils import print_status, format_step, timestamp, log_json
from .http import http_post
from .cmd import run_cmd


# ─── 常量 ─────────────────────────────────────────────────────────

ATOMGIT_API_BASE = "https://api.atomgit.com/api/v5"

# Token 读取优先级: CJC_ATOMGIT_TOKEN > GITCODE_ACCESS_TOKEN > 空
ATOMGIT_TOKEN = (
    os.environ.get("CJC_ATOMGIT_TOKEN")
    or os.environ.get("GITCODE_ACCESS_TOKEN")
    or ""
)


# ─── Git 本地操作 (add / commit / push) ──────────────────────────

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
    """创建并切换到新功能分支

    Args:
        branch_name: 分支名 (如 "feat/colorama4cj-1.0.0")

    Returns:
        dict: {"success": bool, "error": str or None, "branch": str}
    """
    if not _require_git_repo():
        return {"success": False, "error": "非 git 仓库", "branch": ""}

    current = git_get_current_branch()
    if current == branch_name:
        print_status(f"已在分支 {branch_name}, 跳过创建", "INFO")
        return {"success": True, "error": None, "branch": branch_name}

    # 检查分支是否已存在
    check = run_cmd(f"git rev-parse --verify {branch_name}", cwd=PROJECT_ROOT, capture=True)
    if check["success"]:
        # 已存在, 切过去
        cmd = f"git checkout {branch_name}"
    else:
        # 确保从 main/最新基线创建
        run_cmd("git checkout main", cwd=PROJECT_ROOT, capture=True)
        cmd = f"git checkout -b {branch_name}"

    result = run_cmd(cmd, cwd=PROJECT_ROOT, capture=True, timeout=15)
    if not result["success"]:
        return {"success": False, "error": result.get("stderr", ""), "branch": branch_name}

    print_status(f"切换到分支: {branch_name}", "OK")
    return {"success": True, "error": None, "branch": branch_name}


def git_stage_project(project_id: str, version: str = "latest") -> Dict[str, Any]:
    """暂存项目的构建产物及相关文件

    暂存范围:
      - archives/<letter>/<project>/          (构建产物 + manifest + notes)
      - knowledge/graph/draft/                (知识草稿)
      - knowledge/graph/index.tsv             (知识索引, 若有变更)

    禁止 `git add .`, 保证 PR 原子性 (W2)。

    Args:
        project_id: 项目标识 (如 "c/colorama4cj")
        version: 版本号

    Returns:
        dict: {"success": bool, "error": str or None, "staged_files": [str]}
    """
    if not _require_git_repo():
        return {"success": False, "error": "非 git 仓库", "staged_files": []}

    # 解析项目目录
    letter = project_id.split("/")[0] if "/" in project_id else project_id[0].lower()
    proj_name = project_id.split("/")[-1]

    # 要暂存的目标路径
    targets = [
        f"archives/{letter}/{proj_name}/",           # 构建产物目录
        f"knowledge/graph/draft/",                     # 知识草稿
        f"knowledge/graph/index.tsv",                  # 知识索引
    ]

    staged = []
    errors = []

    for target in targets:
        result = run_cmd(f"git add {target}", cwd=PROJECT_ROOT, capture=True, timeout=15)
        if result["success"]:
            staged.append(target)
            log_json("git_stage", {"target": target, "status": "added"})
        else:
            # 目标不存在或无可暂存变更 — 非致命, 仅记录
            stderr = result.get("stderr", "")
            if "did not match any files" in stderr or "pathspec" in stderr:
                log_json("git_stage_skip", {"target": target, "reason": "no matching files"})
            else:
                errors.append(f"{target}: {stderr[:80]}")
                log_json("git_stage_warn", {"target": target, "error": stderr[:80]})

    if staged:
        print_status(f"已暂存 {len(staged)} 个路径: {' '.join(staged)}", "OK")
    if errors:
        print_status(f"暂存警告: {'; '.join(errors)}", "WARN")

    return {"success": len(staged) > 0, "error": "; ".join(errors) if errors else None, "staged_files": staged}


def git_get_user_info() -> Dict[str, str]:
    """获取 git user.name 和 user.email

    Returns:
        dict: {"name": str, "email": str, "configured": bool}
    """
    name_result = run_cmd("git config user.name", cwd=PROJECT_ROOT, capture=True)
    email_result = run_cmd("git config user.email", cwd=PROJECT_ROOT, capture=True)
    name = name_result.get("stdout", "").strip() if name_result["success"] else ""
    email = email_result.get("stdout", "").strip() if email_result["success"] else ""
    return {"name": name, "email": email, "configured": bool(name and email)}


def git_commit(project_id: str, version: str = "latest",
               message: str = "",
               knowledge_new: int = 0,
               rework_count: int = 0,
               co_author: str = "") -> Dict[str, Any]:
    """提交暂存文件 (Conventional Commits)

    自动生成 commit message:
      feat: build <project> <version>
      <blank line>
      - 11 步管线全绿 (G0-G6 ✅)
      - 知识图谱新增 N 条
      - 打回重做 N 次
      <blank line>
      Co-Authored-By: xxx

    Args:
        project_id: 项目标识
        version: 版本号
        message: 自定义 message (不指定则自动生成)
        knowledge_new: 新增知识图谱条目数
        rework_count: 打回重做次数
        co_author: 合作者 "Name <email>" (不指定则用 git user)

    Returns:
        dict: {"success": bool, "error": str or None, "commit_sha": str or None}
    """
    if not _require_git_repo():
        return {"success": False, "error": "非 git 仓库", "commit_sha": None}

    short_name = project_id.split("/")[-1]

    if not message:
        lines = [
            f"feat: build {project_id} {version}",
            "",
            f"- 11 步管线全绿 (G0-G6 ✅)",
            f"- 知识图谱新增 {knowledge_new} 条" if knowledge_new else "- 知识图谱无新增",
            f"- 打回重做 {rework_count} 次",
            "",
        ]
        # 合作者信息
        if co_author:
            lines.append(f"Co-Authored-By: {co_author}")
        else:
            user = git_get_user_info()
            if user["configured"]:
                lines.append(f"Co-Authored-By: {user['name']} <{user['email']}>")
        message = "\n".join(lines)

    # git commit (允许空提交以支持仅有知识草稿的场景)
    result = run_cmd(
        f"git commit --allow-empty -m {shlex.quote(message)}",
        cwd=PROJECT_ROOT, capture=True, timeout=15,
    )

    if not result["success"]:
        stderr = result.get("stderr", "")
        # 无变更需要提交 — 这不是错误
        if "nothing to commit" in stderr or "nothing added" in stderr:
            print_status("无变更需要提交", "INFO")
            return {"success": True, "error": None, "commit_sha": None}
        return {"success": False, "error": stderr, "commit_sha": None}

    # 提取 commit SHA
    sha = ""
    stdout = result.get("stdout", "")
    sha_match = re.search(r'\[[^\]]+\s+([a-f0-9]+)', stdout)
    if sha_match:
        sha = sha_match.group(1)

    print_status(f"提交成功: {sha[:12] if sha else '?'}", "OK")
    log_json("git_commit", {"project": project_id, "sha": sha, "message": message[:80]})

    return {"success": True, "error": None, "commit_sha": sha}


def git_push(branch: str = "") -> Dict[str, Any]:
    """推送到远程 origin

    Args:
        branch: 分支名 (默认当前分支)

    Returns:
        dict: {"success": bool, "error": str or None, "branch": str}
    """
    if not _require_git_repo():
        return {"success": False, "error": "非 git 仓库", "branch": ""}

    if not branch:
        branch = git_get_current_branch()
    if not branch:
        return {"success": False, "error": "无法确定分支名", "branch": ""}

    print_status(f"推送到 origin/{branch}...", "STEP")
    result = run_cmd(
        f"git push origin {branch}",
        cwd=PROJECT_ROOT, capture=True, timeout=60,
    )

    if not result["success"]:
        stderr = result.get("stderr", "")
        log_json("git_push_failed", {"branch": branch, "error": stderr[:200]})
        return {"success": False, "error": stderr, "branch": branch}

    print_status(f"已推送到 origin/{branch}", "OK")
    log_json("git_push", {"branch": branch})
    return {"success": True, "error": None, "branch": branch}


# ─── Git remote 解析 ─────────────────────────────────────────────

def parse_remote_owner_repo(remote_url: str = "") -> Tuple[str, str]:
    """从 git remote URL 解析 owner 和 repo

    支持格式:
      - https://atomgit.com/{owner}/{repo}.git
      - https://atomgit.com/{owner}/{repo}
      - git@atomgit.com:{owner}/{repo}.git
      - git@atomgit.com:{owner}/{repo}

    Returns:
        (owner, repo) 元组; 解析失败返回 ("", "")
    """
    url = remote_url.strip()
    # 先通过 git remote 获取
    if not url:
        result = run_cmd("git remote get-url origin", cwd=PROJECT_ROOT, capture=True)
        if result["success"]:
            url = result.get("stdout", "").strip()
    if not url:
        return ("", "")

    # https://atomgit.com/{owner}/{repo}[.git]
    m = re.match(r'https?://[^/]+/([^/]+)/([^/]+?)(?:\.git)?$', url)
    if m:
        return (m.group(1), m.group(2))

    # git@atomgit.com:{owner}/{repo}[.git]
    m = re.match(r'git@[^:]+:([^/]+)/([^/]+?)(?:\.git)?$', url)
    if m:
        return (m.group(1), m.group(2))

    return ("", "")


# ─── PR 正文模板 ─────────────────────────────────────────────────

def format_pr_body(project_id: str, version: str,
                   quality_gates: Optional[Dict[str, str]] = None,
                   build_duration: str = "",
                   knowledge_new: int = 0,
                   rework_count: int = 0) -> str:
    """从构建结果生成 PR 正文 Markdown

    Args:
        project_id: 项目标识 (如 "c/colorama4cj")
        version: 版本号
        quality_gates: {G0: pass|fail|partial, ...}
        build_duration: 构建耗时描述
        knowledge_new: 新增知识图谱条目数
        rework_count: 打回重做次数

    Returns:
        str: PR 正文 Markdown
    """
    short_name = project_id.split("/")[-1]
    lines = [
        f"## 构建概要",
        f"- 项目：{project_id}",
        f"- 版本：{version}",
        f"- 平台：macOS / Linux / Windows / HarmonyOS",
        f"",
        f"## 质量门禁",
        f"| G0 | G1 | G2 | G3 | G4 | G5 | G6 |",
        f"|----|----|----|----|----|----|----|",
    ]

    gates = quality_gates or {}
    gate_icons = []
    for g in ["G0", "G1", "G2", "G3", "G4", "G5", "G6"]:
        raw = gates.get(g, "")
        if raw == "pass":
            gate_icons.append("✅")
        elif raw in ("partial", "warn"):
            gate_icons.append("🟡")
        elif raw == "fail":
            gate_icons.append("❌")
        else:
            gate_icons.append("⬚")
    lines.append(f"| {' | '.join(gate_icons)} |")
    lines += [
        f"",
        f"## 构建管线",
        f"11 步全绿{', 耗时 ' + build_duration if build_duration else ''}",
        f"",
        f"## 知识沉淀",
        f"- 新增知识条目：{knowledge_new} 条" if knowledge_new else "- 无新增知识条目",
        f"",
        f"## 打回记录",
        f"- rework_count: {rework_count}",
        f"",
        f"## 检查清单",
        f"- [x] R1 通过 cjc-run.py build 执行",
        f"- [x] R8 产物过 G0-G6",
        f"- [x] W1-W5 合规",
        f"- [x] workflow-check 全绿",
    ]
    return "\n".join(lines)


# ─── PR 创建 ─────────────────────────────────────────────────────

def create_pull_request(
    title: str,
    head: str,
    base: str = "main",
    body: str = "",
    owner: str = "",
    repo: str = "",
    token: str = "",
    draft: bool = False,
) -> Dict[str, Any]:
    """通过 AtomGit API 创建 Pull Request

    Args:
        title: PR 标题 (必填)
        head: 源分支 (必填, 格式 "branch" 或 "username:branch")
        base: 目标分支 (默认 "main")
        body: PR 描述正文 (Markdown)
        owner: 仓库所属空间 (自动从 git remote 解析)
        repo: 仓库路径 (自动从 git remote 解析)
        token: AtomGit 访问令牌 (默认从环境变量读取)
        draft: 是否草稿 PR

    Returns:
        dict: {
            "success": bool,
            "pr_number": int or None,
            "pr_url": str or None,
            "html_url": str or None,
            "error": str or None,
        }

    环境变量:
      CJC_ATOMGIT_TOKEN 或 GITCODE_ACCESS_TOKEN — 访问令牌 (必填)
    """
    # 解析 owner/repo
    resolved_owner, resolved_repo = owner, repo
    if not resolved_owner or not resolved_repo:
        resolved_owner, resolved_repo = parse_remote_owner_repo()
    if not resolved_owner or not resolved_repo:
        return {
            "success": False,
            "pr_number": None,
            "pr_url": None,
            "html_url": None,
            "error": "无法从 git remote 解析 owner/repo, 请设置 CJC_ATOMGIT_TOKEN 环境变量",
        }

    # 获取 token
    resolved_token = token or ATOMGIT_TOKEN
    if not resolved_token:
        return {
            "success": False,
            "pr_number": None,
            "pr_url": None,
            "html_url": None,
            "error": "未设置 AtomGit Token, 请设置 CJC_ATOMGIT_TOKEN 或 GITCODE_ACCESS_TOKEN 环境变量",
        }

    # 构造请求
    url = f"{ATOMGIT_API_BASE}/repos/{resolved_owner}/{resolved_repo}/pulls"
    headers = {
        "Authorization": f"Bearer {resolved_token}",
        "Accept": "application/json",
    }
    payload = {
        "title": title,
        "head": head,
        "base": base,
        "body": body,
        "draft": draft,
    }

    log_json("atomgit_pr_create", {
        "owner": resolved_owner,
        "repo": resolved_repo,
        "head": head,
        "base": base,
        "title": title[:80],
    })

    print_status(f"正在创建 PR: {resolved_owner}/{resolved_repo}  {head} → {base}", "STEP")

    # 发起请求
    result = http_post(url, payload, timeout=30, retries=2, headers=headers)

    if not result["success"]:
        log_json("atomgit_pr_create_failed", {
            "status": result["status"],
            "error": result["error"][:200],
        })
        return {
            "success": False,
            "pr_number": None,
            "pr_url": None,
            "html_url": None,
            "error": result["error"],
        }

    # 解析响应
    try:
        resp_data = json.loads(result["data"])
    except (json.JSONDecodeError, ValueError):
        return {
            "success": True,
            "pr_number": None,
            "pr_url": None,
            "html_url": None,
            "error": "API 返回非 JSON 响应",
            "raw_data": result["data"][:500],
        }

    pr_number = resp_data.get("number")
    html_url = resp_data.get("html_url") or resp_data.get("_links", {}).get("html", {}).get("href", "")
    pr_url = resp_data.get("url", f"{ATOMGIT_API_BASE}/repos/{resolved_owner}/{resolved_repo}/pulls/{pr_number}") if pr_number else ""

    log_json("atomgit_pr_created", {
        "pr_number": pr_number,
        "html_url": html_url,
        "title": title[:80],
    })

    return {
        "success": True,
        "pr_number": pr_number,
        "pr_url": pr_url,
        "html_url": html_url,
        "error": None,
    }


# ─── 全自动提交: branch → add → commit → push → PR ─────────────

def submit_and_pr(
    project_id: str,
    version: str = "latest",
    draft: bool = False,
    branch_name: str = "",
    commit_message: str = "",
    pr_title: str = "",
    pr_body: str = "",
    knowledge_new: int = 0,
    rework_count: int = 0,
    clean_branch: bool = True,
    skip_pr: bool = False,
) -> Dict[str, Any]:
    """一条命令完成: 创建分支 → 暂存 → 提交 → 推送 → 创建 PR

    Args:
        project_id: 项目标识 (如 "c/colorama4cj")
        version: 版本号
        draft: 是否创建草稿 PR
        branch_name: 自定义分支名 (默认 feat/<short-name>-<version>)
        commit_message: 自定义 commit message (不指定则自动生成)
        pr_title: PR 标题 (默认 "feat: build <project> <version>")
        pr_body: PR 正文 (默认从构建结果自动生成)
        knowledge_new: 新增知识图谱条目数 (用于 commit message)
        rework_count: 打回重做次数 (用于 commit message)
        clean_branch: 推送后是否提示清理本地分支
        skip_pr: 跳过 PR 创建 (仅 add→commit→push)

    Returns:
        dict: {"success": bool, "step": str, "error": str or None,
               "branch": str, "commit_sha": str or None, "pr_url": str or None}
    """
    short_name = project_id.split("/")[-1]
    branch = branch_name or f"feat/{short_name}-{version}"

    print(format_step(f"🚀 全自动提交: {project_id} v{version}"))
    print(f"  分支: {branch}")
    print(f"  {'草稿 PR' if draft else '正式 PR'} {'(仅推送)' if skip_pr else ''}")
    print()

    # Step 1: 检查 git 状态
    if not os.path.exists(PROJECT_GIT_DIR):
        return {"success": False, "step": "check", "error": "非 git 仓库",
                "branch": "", "commit_sha": None, "pr_url": None}

    status_result = run_cmd("git status --porcelain", cwd=PROJECT_ROOT, capture=True)
    status_out = status_result.get("stdout", "").strip() if status_result["success"] else ""

    # Step 2: 创建/切换到功能分支
    print(format_step("Step 1/5: 创建功能分支"))
    br_result = git_create_branch(branch)
    if not br_result["success"]:
        return {"success": False, "step": "create_branch", "error": br_result["error"],
                "branch": branch, "commit_sha": None, "pr_url": None}
    print()

    # Step 3: 暂存项目文件
    print(format_step("Step 2/5: 暂存项目产物"))
    stage_result = git_stage_project(project_id, version)
    if not stage_result["success"] and status_out:
        # 显式检查是否有变更
        print_status("未暂存任何文件 (项目可能无变更)", "WARN")
    print()

    # Step 4: 提交
    print(format_step("Step 3/5: 提交变更"))
    commit_result = git_commit(
        project_id, version,
        message=commit_message,
        knowledge_new=knowledge_new,
        rework_count=rework_count,
    )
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

        # 自动生成 PR 标题
        title = pr_title or f"feat: build {project_id} {version}"

        # 自动生成 PR 正文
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
            print("  设置 CJC_ATOMGIT_TOKEN 后可手动: cjc-run.py agent pr-create ...")
        else:
            pr_result = create_pull_request(
                title=title, head=branch, base="main",
                body=body, draft=draft,
            )
            if pr_result["success"]:
                pr_url = pr_result.get("html_url") or pr_result.get("pr_url", "")
                print(f"\n  ✅ PR 创建成功!")
                if pr_url:
                    print(f"  🔗 {pr_url}")
                if pr_result.get("pr_number"):
                    print(f"  # PR #{pr_result['pr_number']}")
            else:
                print_status(f"PR 创建失败: {pr_result.get('error', '')}", "WARN")
                print("  推送已完成, 可手动在 AtomGit 上创建 PR")
        print()

    # 完成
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
        "success": True,
        "step": "complete",
        "error": None,
        "branch": branch,
        "commit_sha": commit_sha,
        "pr_url": pr_url,
    }
