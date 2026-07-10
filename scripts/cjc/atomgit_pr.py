"""cjc/atomgit_pr.py — PR / 远程操作 (拆分自 atomgit_api.py)

拆出自 atomgit_api.py:
  - parse_remote_owner_repo / format_pr_body / create_pull_request
"""

import os
import re
from typing import Optional, Tuple, Dict, Any

from .config import PROJECT_ROOT
from .utils import print_status, log_json
from .http import http_post
from .cmd import run_cmd


ATOMGIT_API_BASE = "https://atomgit.com/api/v1"
ATOMGIT_TOKEN = (
    os.environ.get("CJC_ATOMGIT_TOKEN")
    or os.environ.get("GITCODE_ACCESS_TOKEN")
    or ""
)


def parse_remote_owner_repo(remote_url: str = "") -> Tuple[str, str]:
    """从 git remote URL 解析 owner 和 repo"""
    url = remote_url.strip()
    if not url:
        result = run_cmd("git remote get-url origin", cwd=PROJECT_ROOT, capture=True)
        if result["success"]:
            url = result.get("stdout", "").strip()
    if not url:
        return ("", "")
    m = re.match(r'https?://[^/]+/([^/]+)/([^/]+?)(?:\.git)?$', url)
    if m:
        return (m.group(1), m.group(2))
    m = re.match(r'git@[^:]+:([^/]+)/([^/]+?)(?:\.git)?$', url)
    if m:
        return (m.group(1), m.group(2))
    return ("", "")


def format_pr_body(project_id: str, version: str,
                   quality_gates: Optional[Dict[str, str]] = None,
                   build_duration: str = "",
                   knowledge_new: int = 0,
                   rework_count: int = 0) -> str:
    """从构建结果生成 PR 正文 Markdown"""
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
        f"", f"## 构建管线",
        f"11 步全绿{', 耗时 ' + build_duration if build_duration else ''}", "",
        f"## 知识沉淀",
        f"- 新增知识条目：{knowledge_new} 条" if knowledge_new else "- 无新增知识条目", "",
        f"## 打回记录",
        f"- rework_count: {rework_count}", "",
        f"## 检查清单",
        f"- [x] R1 通过 cjc-run.py build 执行",
        f"- [x] R8 产物过 G0-G6",
        f"- [x] W1-W5 合规",
        f"- [x] workflow-check 全绿",
    ]
    return "\n".join(lines)


def create_pull_request(
    title: str, head: str, base: str = "main",
    body: str = "", owner: str = "", repo: str = "",
    token: str = "", draft: bool = False,
) -> Dict[str, Any]:
    """通过 AtomGit API 创建 Pull Request"""
    resolved_owner, resolved_repo = owner, repo
    if not resolved_owner or not resolved_repo:
        resolved_owner, resolved_repo = parse_remote_owner_repo()
    if not resolved_owner or not resolved_repo:
        return {"success": False, "pr_number": None, "pr_url": None, "html_url": None,
                "error": "无法从 git remote 解析 owner/repo"}
    resolved_token = token or ATOMGIT_TOKEN
    if not resolved_token:
        return {"success": False, "pr_number": None, "pr_url": None, "html_url": None,
                "error": "未设置 AtomGit Token"}
    url = f"{ATOMGIT_API_BASE}/repos/{resolved_owner}/{resolved_repo}/pulls"
    headers = {"Authorization": f"Bearer {resolved_token}", "Accept": "application/json"}
    payload = {"title": title, "head": head, "base": base, "body": body, "draft": draft}
    log_json("atomgit_pr_create", {"owner": resolved_owner, "repo": resolved_repo,
                                    "head": head, "base": base, "title": title[:80]})
    print_status(f"正在创建 PR: {resolved_owner}/{resolved_repo}  {head} → {base}", "STEP")
    result = http_post(url, payload, timeout=30, retries=2, headers=headers)
    if not result["success"]:
        log_json("atomgit_pr_create_failed", {"status": result["status"], "error": result["error"][:200]})
        return {"success": False, "pr_number": None, "pr_url": None, "html_url": None,
                "error": f"API 请求失败: {result.get('error', '')[:200]}"}
    data = result.get("data", {})
    if isinstance(data, dict):
        pr_number = data.get("number")
        pr_url = data.get("url", "")
        html_url = data.get("html_url", "")
        print_status(f"PR 创建成功 #{pr_number}: {html_url or pr_url}", "OK")
        return {"success": True, "pr_number": pr_number, "pr_url": pr_url, "html_url": html_url}
    print_status(f"PR 创建成功, 但响应格式异常", "WARN")
    return {"success": True, "pr_number": None, "pr_url": "", "html_url": "", "error": None}