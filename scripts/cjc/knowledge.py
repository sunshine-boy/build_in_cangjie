"""
cjc/knowledge.py - 知识图谱管理
"""

import os
import sys
from .config import GRAPH_DIR, DOC_DIR
from .utils import print_status, format_step
from .io_helpers import save_yaml, save_text, load_text


def cmd_graph(args: list) -> None:
    """知识图谱管理
    
    用法:
      cjc-run.py graph list                列出所有知识条目
      cjc-run.py graph add --draft         添加草稿条目
      cjc-run.py graph validate            校验所有条目完整性
      cjc-run.py graph metrics             知识图谱质量度量
      cjc-run.py graph promote <draft> [id] 草稿升级为正式条目
    """
    if not args:
        print("用法: cjc-run.py graph list|add|validate|metrics|promote")
        sys.exit(1)
    
    subcmd = args[0]
    
    if subcmd == "list":
        _cmd_graph_list()
    elif subcmd == "add":
        _cmd_graph_add(args[1:])
    elif subcmd == "validate":
        from cjc.kb_quality import cmd_graph_validate
        cmd_graph_validate(args[1:])
    elif subcmd == "metrics":
        from cjc.kb_quality import cmd_graph_metrics
        cmd_graph_metrics(args[1:])
    elif subcmd == "promote":
        from cjc.kb_quality import cmd_graph_promote
        cmd_graph_promote(args[1:])
    else:
        print(f"未知子命令: {subcmd}")


def _cmd_graph_list():
    """列出所有知识条目"""
    print(format_step("知识图谱条目列表"))
    
    index_path = os.path.join(GRAPH_DIR, "index.tsv")
    if not os.path.exists(index_path):
        print_status("index.tsv 不存在", "WARN")
        return
    
    entries = []
    with open(index_path, "r", encoding="utf-8") as f:
        lines = f.read().strip().split("\n")
        if len(lines) < 2:
            print_status("索引为空", "INFO")
            return
        
        headers = lines[0].split("\t")
        for line in lines[1:]:
            if line.strip():
                values = line.split("\t")
                entry = dict(zip(headers, values))
                entries.append(entry)
    
    # 按类别统计
    from collections import Counter
    cats = Counter(e.get("category", "unknown") for e in entries)
    
    print(f"\n  总计: {len(entries)} 条\n")
    print("  按类别:")
    for cat, count in cats.most_common():
        print(f"    {cat}: {count} 条")
    
    print("\n  最近 10 条:")
    for e in entries[-10:]:
        print(f"    {e.get('id', '?')} — {e.get('title', '?')}")


def _cmd_graph_add(args: list) -> None:
    """添加知识图谱草稿"""
    draft = "--draft" in args
    quick = "--quick" in args
    
    draft_dir = os.path.join(GRAPH_DIR, "draft")
    os.makedirs(draft_dir, exist_ok=True)
    
    print(format_step("添加知识图谱" + ("草稿" if draft else "条目")))
    
    if quick:
        from datetime import datetime
        entry_id = input("  错误 ID (如 C030): ").strip()
        title = input("  标题: ").strip()
        category = input("  类别 (compile/link/platform/dependency/toolchain/runtime): ").strip()
        severity = input("  严重度 (error/warning): ").strip()
        keywords = input("  匹配关键词 (逗号分隔): ").strip()
        root_cause = input("  根因分析: ").strip()
        solution = input("  解决方案: ").strip()
        error_pattern = ""
        verification = ""
    else:
        print("  请提供以下信息:\n")
        entry_id = input("  错误 ID (如 C030): ").strip()
        title = input("  标题: ").strip()
        category = input("  类别 (compile/link/platform/dependency/toolchain/runtime): ").strip()
        severity = input("  严重度 (error/warning): ").strip()
        keywords = input("  匹配关键词 (逗号分隔): ").strip()
        print("\n  — 错误特征 (编译输出 / 堆栈 / 平台信息) —")
        print("  (可选, 留空则生成模板)")
        error_pattern = input("  > ").strip()
        print("\n  — 根因分析 —")
        root_cause = input("  > ").strip()
        print("\n  — 解决方案 —")
        solution = input("  > ").strip()
        print("\n  — 验证步骤 (可选, 留空则生成模板) —")
        print("  (如: cjpm build --clean / 确认 xx 宏已定义)")
        verification = input("  > ").strip()
    
    # 保存 KV
    kv_path = os.path.join(draft_dir, f"{entry_id}.kv") if draft else os.path.join(GRAPH_DIR, f"{entry_id}.kv")
    kv_data = {
        "id": entry_id,
        "title": title,
        "category": category,
        "severity": severity,
        "match_keywords": keywords,
        "root_cause": root_cause,
        "solution": solution,
        "error_pattern": error_pattern or "",
        "verification": verification or "",
    }
    save_yaml(kv_path, kv_data)
    
    # 保存 MD
    doc_path = os.path.join(draft_dir, f"{entry_id}.md") if draft else os.path.join(DOC_DIR, f"{entry_id}.md")
    
    error_section = (
        f"## 错误特征\n\n```\n<!-- FIXME: 粘贴编译错误输出 / 堆栈跟踪 -->\n{error_pattern if error_pattern else '<!-- 示例: cjc: error: unresolved reference to std.Collection -->'}\n```\n"
        if error_pattern or not quick
        else "## 错误特征\n\n<!-- FIXME: 粘贴编译错误输出 / 堆栈跟踪 -->\n"
    )
    
    verify_section = (
        f"## 验证\n\n<!-- FIXME: 补充验证步骤 -->\n{verification if verification else '<!-- 示例: 1. 执行 cjpm build --clean  2. 确认编译通过 -->'}\n"
        if verification or not quick
        else "## 验证\n\n<!-- FIXME: 补充验证步骤 -->\n"
    )
    
    md_content = f"""# {entry_id}: {title}

{error_section}
## 根因分析
{root_cause}

## 解决方案
{solution}

{verify_section}
"""
    save_text(doc_path, md_content)
    
    # 统计填充率
    filled = sum(1 for v in [error_pattern, verification] if v)
    total = 2
    print(f"\n  {'✅' if filled == total else '⚠️'} 条目已保存: {kv_path}")
    print(f"  📄 MD 文档: {doc_path}")
    print(f"  📊 填充率: {filled}/{total} 可选字段已填写")
    
    if filled < total:
        missing = []
        if not error_pattern:
            missing.append("错误特征")
        if not verification:
            missing.append("验证步骤")
        print(f"  ⚠️ 待补全: {', '.join(missing)}")
        print(f"     搜索 'FIXME' 找到模板占位标记")
    
    if draft:
        print(f"\n  草稿已保存到 knowledge/graph/draft/")
        print(f"  完善后使用: cjc-run.py graph promote {entry_id}.kv [正式ID]")
