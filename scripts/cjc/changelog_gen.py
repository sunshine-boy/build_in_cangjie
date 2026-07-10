"""cjc/changelog_gen.py — CHANGELOG 自动更新 (P1-5)

从 git log 自动生成/追加 CHANGELOG.md 条目。

用法:
  cjc-run.py changelog generate [--since=<tag>]  从 git log 生成条目
  cjc-run.py changelog show                       显示当前 CHANGELOG 摘要
"""

import os
import re
import sys
from datetime import datetime

from .config import PROJECT_ROOT
from .utils import print_status, format_step, log_json
from .cmd import run_cmd
from .io_helpers import save_text, load_text
from .version_mgr import _read_current_version


CHANGELOG_FILE = os.path.join(PROJECT_ROOT, "CHANGELOG.md")


def _get_git_log(since: str = None) -> list:
    """获取 git log 条目列表"""
    cmd = ["git", "log", "--oneline", "--no-decorate"]
    if since:
        cmd.append(f"{since}..HEAD")

    r = run_cmd(cmd, cwd=PROJECT_ROOT)
    if not r["success"]:
        print_status(f"git log 失败: {r['stderr']}", "WARN")
        return []

    lines = r["stdout"].strip().split("\n")
    commits = []
    for line in lines:
        if not line.strip():
            continue
        parts = line.strip().split(" ", 1)
        if len(parts) == 2:
            commits.append({"hash": parts[0], "message": parts[1]})
    return commits


def _classify_commit(message: str) -> str:
    """根据 commit message 前缀分类"""
    prefix_map = {
        "feat": "新功能",
        "fix": "修复",
        "docs": "文档",
        "refactor": "重构",
        "test": "测试",
        "chore": "工程",
        "perf": "性能",
        "style": "样式",
        "ci": "CI",
    }
    for prefix, label in prefix_map.items():
        if message.startswith(prefix + ":") or message.startswith(prefix + "("):
            return label
    return "其他"


def _get_last_changelog_version() -> str:
    """从 CHANGELOG.md 获取最新版本号"""
    if not os.path.exists(CHANGELOG_FILE):
        return None
    content = load_text(CHANGELOG_FILE)
    m = re.search(r"^## v?(\d+\.\d+\.\d+)", content, re.MULTILINE)
    return m.group(1) if m else None


def _add_version_header(version: str) -> None:
    """在 CHANGELOG.md 顶部添加新版本标题"""
    if not os.path.exists(CHANGELOG_FILE):
        # 创建新文件
        content = f"# CHANGELOG\n\n## v{version} ({datetime.now().strftime('%Y-%m-%d')})\n\n"
        save_text(CHANGELOG_FILE, content)
        print_status(f"CHANGELOG 已创建: v{version}", "OK")
        return

    content = load_text(CHANGELOG_FILE)
    today = datetime.now().strftime("%Y-%m-%d")
    header = f"## v{version} ({today})\n\n"
    new_entry = f"\n\n---\n\n## v{version} ({today})\n\n"
    # 检查是否已存在
    if re.search(rf"^## v{version}\b", content, re.MULTILINE):
        print_status(f"CHANGELOG 中 v{version} 已存在，跳过添加标题", "INFO")
        return

    # 在第一个 ## 之前插入
    lines = content.split("\n")
    insert_pos = 0
    for i, line in enumerate(lines):
        if line.startswith("## ") and "CHANGELOG" not in line:
            insert_pos = i
            break
    else:
        insert_pos = len(lines)

    lines.insert(insert_pos, f"\n\n---\n\n## v{version} ({today})\n")
    save_text(CHANGELOG_FILE, "\n".join(lines))
    print_status(f"CHANGELOG 头部已添加: v{version}", "OK")


def _generate_entry(commits: list, version: str) -> str:
    """从 commit 列表生成 CHANGELOG 条目"""
    today = datetime.now().strftime("%Y-%m-%d")

    # 按类型分组
    categories = {}
    for c in commits:
        label = _classify_commit(c["message"])
        if label not in categories:
            categories[label] = []
        categories[label].append(c)

    lines = [f"## v{version} ({today})", ""]

    for label, group in sorted(categories.items()):
        lines.append(f"### {label}")
        for c in group:
            lines.append(f"- {c['message']}  ({c['hash'][:7]})")
        lines.append("")

    lines.append(f"**总结**: {len(commits)} 次提交\n")
    return "\n".join(lines)


def cmd_changelog(args: list) -> None:
    """CLI: cjc-run.py changelog [generate|show] [...]"""
    if not args:
        print("用法:")
        print("  cjc-run.py changelog generate [--since=<tag>]  从 git log 生成条目")
        print("  cjc-run.py changelog show                       显示当前摘要")
        return

    subcmd = args[0]

    if subcmd == "generate":
        since = None
        for a in args[1:]:
            if a.startswith("--since="):
                since = a.split("=", 1)[1]

        if not since:
            last_ver = _get_last_changelog_version()
            if last_ver:
                since = f"v{last_ver}"
                print_status(f"自动检测上个版本: {since}", "INFO")

        commits = _get_git_log(since=since) if since else _get_git_log()
        if not commits:
            print_status("无新提交或 git 不可用", "INFO")
            return

        version = _read_current_version()
        entry = _generate_entry(commits, version)

        # 写入 CHANGELOG
        if os.path.exists(CHANGELOG_FILE):
            existing = load_text(CHANGELOG_FILE)
            # 检查是否已包含此版本
            if re.search(rf"^## v{version}\b", existing, re.MULTILINE):
                print_status(f"v{version} 已存在于 CHANGELOG 中，跳过追加", "INFO")
                return
            # 在第一个版本标题前插入
            lines = existing.split("\n")
            insert_pos = 0
            for i, line in enumerate(lines):
                if re.match(r"^## v?\d+\.\d+\.\d+", line):
                    insert_pos = i
                    break
            else:
                insert_pos = len(lines)
            lines.insert(insert_pos, entry + "\n\n---\n\n")
            save_text(CHANGELOG_FILE, "\n".join(lines))
        else:
            save_text(CHANGELOG_FILE, f"# CHANGELOG\n\n{entry}\n")

        print_status(f"CHANGELOG 已更新: v{version} ({len(commits)} 次提交)", "OK")
        print(f"  文件: {CHANGELOG_FILE}")
        print()
        for c in commits:
            print(f"  {c['hash'][:7]} {c['message']}")

    elif subcmd == "show":
        if not os.path.exists(CHANGELOG_FILE):
            print("CHANGELOG.md 不存在")
            return
        content = load_text(CHANGELOG_FILE)
        # 只显示前 20 行
        lines = content.split("\n")
        for line in lines[:20]:
            print(line)
        if len(lines) > 20:
            print(f"... ({len(lines)} 行总)")

    else:
        print(f"未知子命令: {subcmd}")
        print("可用: generate, show")
        sys.exit(1)
