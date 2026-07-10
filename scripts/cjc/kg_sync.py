"""cjc/kg_sync.py — 知识图谱增量自动同步 (P1-10)

将知识图谱增量变更同步到远程仓库 (AtomGit)，
确保 knowledge/graph/ 和 knowledge/doc/ 的条目与远程一致。

用法:
  cjc-run.py kg-sync status        查看本地 vs 远程差异
  cjc-run.py kg-sync push          推送本地新增/修改条目到远程
  cjc-run.py kg-sync pull          拉取远程新条目到本地
  cjc-run.py kg-sync stats         知识图谱统计
"""

import os
import sys
import re

from .config import GRAPH_DIR, DOC_DIR, KNOWLEDGE_DIR
from .utils import print_status, format_step
from .cmd import run_cmd
from .io_helpers import load_text


def _count_entries() -> dict:
    """统计知识图谱条目"""
    kv_files = set()
    if os.path.isdir(GRAPH_DIR):
        kv_files = {f[:-3] for f in os.listdir(GRAPH_DIR) if f.endswith(".kv")}

    md_files = set()
    if os.path.isdir(DOC_DIR):
        md_files = {f[:-3] for f in os.listdir(DOC_DIR) if f.endswith(".md")}

    return {
        "total_kv": len(kv_files),
        "total_md": len(md_files),
        "orphan_kv": len(kv_files - md_files),
        "orphan_md": len(md_files - kv_files),
        "paired": len(kv_files & md_files),
    }


def _kg_is_git_repo() -> bool:
    """检查 knowledge/ 是否在 git 管理下"""
    return os.path.isdir(os.path.join(KNOWLEDGE_DIR, ".git")) or \
           os.path.isdir(os.path.join(os.path.dirname(KNOWLEDGE_DIR), ".git"))


def _git_kg_cmd(cmd_args: list, cwd: str = None) -> dict:
    """在 knowledge 目录执行 git 命令"""
    if not cwd:
        cwd = KNOWLEDGE_DIR
    return run_cmd(cmd_args, cwd=cwd)


def cmd_kg_sync(args: list) -> None:
    """CLI: cjc-run.py kg-sync [status|push|pull|stats] [...]"""
    if not args:
        print("用法:")
        print("  cjc-run.py kg-sync status    查看本地 vs 远程差异")
        print("  cjc-run.py kg-sync push      推送本地新增/修改条目")
        print("  cjc-run.py kg-sync pull      拉取远程新条目到本地")
        print("  cjc-run.py kg-sync stats     知识图谱统计")
        return

    subcmd = args[0]

    if subcmd == "stats":
        stats = _count_entries()
        print(format_step("知识图谱统计"))
        print(f"  KV 条目: {stats['total_kv']}")
        print(f"  MD 文档: {stats['total_md']}")
        print(f"  KV⇔MD 配对: {stats['paired']}")
        print(f"  孤儿 KV: {stats['orphan_kv']}")
        print(f"  孤儿 MD: {stats['orphan_md']}")
        print(f"  目录: {GRAPH_DIR}")
        return

    if subcmd == "status":
        stats = _count_entries()
        print(format_step("知识图谱状态"))
        print(f"  KV 文件: {stats['total_kv']}")
        print(f"  MD 文件: {stats['total_md']}")
        print(f"  配对率: {stats['paired']}/{stats['total_kv']} "
              f"({stats['paired']/max(stats['total_kv'],1)*100:.0f}%)")

        if _kg_is_git_repo():
            # 检查 git diff
            r = _git_kg_cmd(["git", "status", "--porcelain"])
            if r["success"] and r["stdout"].strip():
                lines = r["stdout"].strip().split("\n")
                print(f"\n  未提交变更: {len(lines)} 个文件")
                for line in lines[:20]:
                    print(f"    {line}")
            else:
                print(f"\n  知识图谱无变更")

        return

    if subcmd == "push":
        if not _kg_is_git_repo():
            print_status("knowledge/ 不在 git 管理下，跳过推送", "WARN")
            return

        # git add
        r = _git_kg_cmd(["git", "add", "-A"])
        if not r["success"]:
            print_status(f"git add 失败: {r['stderr']}", "ERROR")
            return

        # 检查是否有变更
        r = _git_kg_cmd(["git", "diff", "--cached", "--quiet"])
        if r["success"]:
            print_status("无变更需要推送", "INFO")
            return

        # git commit
        stats = _count_entries()
        r = _git_kg_cmd([
            "git", "commit", "-m",
            f"chore: sync knowledge graph ({stats['total_kv']} KV, {stats['total_md']} MD)"
        ])
        if not r["success"]:
            print_status(f"git commit 失败: {r['stderr']}", "ERROR")
            return
        print_status("知识图谱变更已提交", "OK")

        # git push
        r = _git_kg_cmd(["git", "push"], timeout=60)
        if r["success"]:
            print_status("知识图谱已推送到远程", "OK")
        else:
            print_status(f"git push 失败: {r['stderr']}", "WARN")

        return

    if subcmd == "pull":
        if not _kg_is_git_repo():
            print_status("knowledge/ 不在 git 管理下，跳过拉取", "WARN")
            return

        r = _git_kg_cmd(["git", "pull"], timeout=60)
        if r["success"]:
            print_status("知识图谱已从远程更新", "OK")
            stats = _count_entries()
            print(f"  当前: {stats['total_kv']} KV, {stats['total_md']} MD")
        else:
            print_status(f"git pull 失败: {r['stderr']}", "WARN")

        return

    print(f"未知子命令: {subcmd}")
    print("可用: status, push, pull, stats")
    sys.exit(1)
