"""
cjc/knowledge.py - 知识图谱管理
"""

import os
import sys
from .config import GRAPH_DIR, DOC_DIR
from .utils import print_status, format_step, save_yaml, save_text, load_text


def cmd_graph(args):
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


def _cmd_graph_add(args):
    """添加知识图谱草稿"""
    draft = "--draft" in args
    
    draft_dir = os.path.join(GRAPH_DIR, "draft")
    os.makedirs(draft_dir, exist_ok=True)
    
    print(format_step("添加知识图谱草稿"))
    print("  请提供以下信息:")
    
    entry_id = input("  错误 ID (如 C030): ").strip()
    title = input("  标题: ").strip()
    category = input("  类别 (compile/link/platform/dependency/toolchain/runtime): ").strip()
    severity = input("  严重度 (error/warning): ").strip()
    keywords = input("  匹配关键词 (逗号分隔): ").strip()
    root_cause = input("  根因分析: ").strip()
    solution = input("  解决方案: ").strip()
    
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
    }
    save_yaml(kv_path, kv_data)
    
    # 保存 MD
    doc_path = os.path.join(draft_dir, f"{entry_id}.md") if draft else os.path.join(DOC_DIR, f"{entry_id}.md")
    md_content = f"""# {entry_id}: {title}

## 错误特征
（待补充）

## 根因分析
{root_cause}

## 解决方案
{solution}

## 验证
（待补充）
"""
    save_text(doc_path, md_content)
    
    print_status(f"条目已保存: {kv_path}", "OK")
    if draft:
        print("  草稿已进入 knowledge/graph/draft/，请提交 PR 审核")
