"""cjc/corpus_rag_cli.py - CangjieCorpus RAG: CLI 入口 (拆分阶段3: 自 corpus_rag.py 拆出)

机械拆分自 corpus_rag.py L161-275 (cmd_corpus/_cmd_corpus_sync/_cmd_corpus_status)。
下游 `from .corpus_rag import cmd_corpus` (cjc-run.py) 经壳 re-export 透传不变。
依赖 corpus_rag_core 的常量 + search_corpus/_display_results/_build_index/_corpus_index_path。
"""
import os
import sys
import json

from .utils import print_status, format_step
from .io_helpers import load_text
from .cmd import run_cmd
from .corpus_rag_core import (
    CORPUS_GIT_URL, CORPUS_DIR, RUNTIME_BRANCH, STD_MODULES, SECTION_WEIGHTS,
    search_corpus, _display_results, _build_index, _corpus_index_path,
)


def cmd_corpus(args: list) -> None:
    """CLI 入口: cjc-run.py corpus <subcommand> [options]

    用法:
      cjc-run.py corpus sync         下载/同步 CangjieCorpus
      cjc-run.py corpus search <关键词>  搜索 Corpus 文档
      cjc-run.py corpus status       查看 Corpus 状态
      cjc-run.py corpus rebuild-index 重建索引
    """
    if not args:
        print("用法: cjc-run.py corpus sync|search|status|rebuild-index")
        print("")
        print("子命令:")
        print("  sync            下载/同步 CangjieCorpus")
        print("  search <关键词>   搜索 Corpus 文档")
        print("  status          查看 Corpus 状态")
        print("  rebuild-index   重建索引")
        sys.exit(1)

    subcmd = args[0]

    if subcmd == "sync":
        _cmd_corpus_sync()
    elif subcmd == "search":
        query = " ".join(args[1:]) if len(args) > 1 else ""
        if not query:
            print("用法: cjc-run.py corpus search <关键词>")
            sys.exit(1)
        results = search_corpus(query)
        _display_results(results)
    elif subcmd == "status":
        _cmd_corpus_status()
    elif subcmd == "rebuild-index":
        print(format_step("重建 Corpus 索引"))
        index = _build_index()
        print_status(f"索引重建完成: {index['total_files']} 个文件, {index['total_chars']} 字符", "OK")
    else:
        print(f"未知子命令: {subcmd}")
        sys.exit(1)


def _cmd_corpus_sync():
    """下载/同步 CangjieCorpus"""
    print(format_step("同步 CangjieCorpus"))
    print_status(f"仓库: {CORPUS_GIT_URL}", "INFO")
    print_status(f"目标: {CORPUS_DIR}", "INFO")

    if os.path.exists(CORPUS_DIR):
        # 已存在，拉取更新
        print_status("正在拉取最新更新...", "STEP")
        result = run_cmd("git pull origin main", cwd=CORPUS_DIR, timeout=120, capture=True)
        if result["success"]:
            print_status("Corpus 已更新到最新版本", "OK")
        else:
            print_status(f"更新失败: {result['stderr']}", "WARN")
            print_status("将使用本地版本", "WARN")
    else:
        # 首次克隆
        os.makedirs(os.path.dirname(CORPUS_DIR), exist_ok=True)
        print_status("正在首次克隆 CangjieCorpus...", "STEP")
        result = run_cmd(["git", "clone", "--depth=1", CORPUS_GIT_URL, CORPUS_DIR], timeout=300, capture=True)
        if result["success"]:
            print_status("Corpus 下载完成", "OK")
        else:
            print_status(f"克隆失败: {result['stderr']}", "ERROR")
            sys.exit(1)

    # 重建索引
    index = _build_index()
    print_status(f"索引: {index['total_files']} 个文件, {index['total_chars']} 字符", "OK")
    for section, info in index["sections"].items():
        print_status(f"  {section}: {info['count']} 个文件", "INFO")


def _cmd_corpus_status():
    """查看 CangjieCorpus 状态"""
    print(format_step("CangjieCorpus 状态"))

    if not os.path.exists(CORPUS_DIR):
        print_status("❌ Corpus 未同步", "ERROR")
        print("  请运行: cjc-run.py corpus sync")
        return

    # 读取索引
    index_path = _corpus_index_path()
    if os.path.exists(index_path):
        index = json.loads(load_text(index_path))
    else:
        index = _build_index()

    # Git 信息
    git_log = run_cmd('git log --oneline -1', cwd=CORPUS_DIR, capture=True)
    git_commit = git_log.get("stdout", "unknown") if git_log["success"] else "unknown"

    print_status(f"✅ Corpus 已同步", "OK")
    print(f"  路径: {CORPUS_DIR}")
    print(f"  Git: {git_commit}")
    print(f"  文件数: {index.get('total_files', 0)}")
    print(f"  总字符: {index.get('total_chars', 0)}")
    print(f"  索引时间: {index.get('built_at', 'unknown')}")
    print()
    print(f"  API 对齐: cangjie_runtime {RUNTIME_BRANCH}")
    print(f"  std 模块: {len(STD_MODULES)} 个")
    print(f"    高频: io, collection, convert, fs, core, sync, time, regex, math, net")
    print(f"    标准: console, env, crypto, random, sort, process, unicode, binary, runtime")
    print(f"    专项: ast, reflect, unittest, argopt, deriving, database, objectpool, overflow, ref, posix")
    print()

    sections = index.get("sections", {})
    if sections:
        print("  分类:")
        for name, info in sorted(sections.items()):
            weight = SECTION_WEIGHTS.get(name, 0.5)
            bar = "█" * int(weight * 10) + "░" * (10 - int(weight * 10))
            print(f"    {name:10s} {bar} {info['count']:4d} 文件  (权重 {weight:.1f})")
