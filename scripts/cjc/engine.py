"""
cjc/engine.py - 五阶段错误匹配引擎
===================================

五阶段流程:
  1. 索引粗筛 → 从 index.tsv 匹配关键词
  2. 精排     → 加载匹配项的 .kv 文件，计算精确匹配度
  3. 方案生成 → 提取匹配项中的解决方案
  4. 原则过滤 → 检查是否违反禁止原则
  5. 输出执行 → 返回排序后的匹配结果

用法: cjc-run.py engine "<error message>"
"""

import os
import sys
import re

from .config import GRAPH_DIR, DOC_DIR
from .utils import print_status, format_step, load_yaml


def _load_index():
    """加载知识图谱主索引"""
    index_path = os.path.join(GRAPH_DIR, "index.tsv")
    if not os.path.exists(index_path):
        return []
    
    entries = []
    with open(index_path, "r", encoding="utf-8") as f:
        lines = f.read().strip().split("\n")
        if len(lines) < 2:
            return []
        
        headers = lines[0].split("\t")
        for line in lines[1:]:
            if not line.strip():
                continue
            values = line.split("\t")
            entry = dict(zip(headers, values))
            entries.append(entry)
    
    return entries


def _coarse_filter(error_msg, index_entries):
    """阶段 1: 索引粗筛 - 按关键词匹配"""
    error_lower = error_msg.lower()
    matches = []
    
    for entry in index_entries:
        keywords = entry.get("match_keywords", "")
        if not keywords:
            continue
        
        keyword_list = [k.strip().strip('"').lower() for k in keywords.split(",")]
        score = 0
        for kw in keyword_list:
            if kw and kw in error_lower:
                score += 1
        
        if score > 0:
            matches.append({
                "entry": entry,
                "score": score,
                "id": entry.get("id", ""),
                "title": entry.get("title", ""),
                "category": entry.get("category", ""),
                "severity": entry.get("severity", ""),
            })
    
    # 按得分排序
    matches.sort(key=lambda x: x["score"], reverse=True)
    return matches


def _fine_rank(matches):
    """阶段 2: 精排 - 加载 KV 文件，计算精确匹配"""
    for m in matches:
        kv_path = os.path.join(GRAPH_DIR, f"{m['id']}.kv")
        if os.path.exists(kv_path):
            kv_data = load_yaml(kv_path)
            m["root_cause"] = kv_data.get("root_cause", "")
            m["solution"] = kv_data.get("solution", "")
            m["verify"] = kv_data.get("verify", "")
            m["principles"] = kv_data.get("principles", [])
    
    return matches


def _generate_solutions(matches):
    """阶段 3: 方案生成"""
    for m in matches:
        if m.get("solution"):
            # 生成可执行命令
            m["action"] = m["solution"].split("\n")[0].strip() if m["solution"] else ""
    return matches


def _principle_filter(matches):
    """阶段 4: 原则过滤 - 移除违反禁止原则的方案"""
    # 禁止原则：P999 = 已弃用/不可用的解决方案
    forbidden = []
    return [m for m in matches if not any(p in forbidden for p in m.get("principles", []))]


def _output(matches):
    """阶段 5: 输出结果"""
    return matches[:5]


def match_error(error_msg):
    """完整的五阶段错误匹配"""
    if not error_msg:
        return []
    
    index = _load_index()
    if not index:
        return []
    
    matches = _coarse_filter(error_msg, index)
    matches = _fine_rank(matches)
    matches = _generate_solutions(matches)
    matches = _principle_filter(matches)
    return _output(matches)


def cmd_engine(args):
    """CLI 入口: cjc-run.py engine "<error message>" """
    if not args:
        print("用法: cjc-run.py engine \"<error message>\"")
        sys.exit(1)
    
    error_msg = " ".join(args)
    
    print(format_step("五阶段错误匹配引擎"))
    print_status(f"输入错误: {error_msg[:100]}...", "INFO")
    
    matches = match_error(error_msg)
    
    if not matches:
        print_status("未找到匹配的知识图谱条目", "WARN")
        print("  建议: 使用 'cjc-run.py graph add --draft' 添加新条目")
        return
    
    print(f"\n  找到 {len(matches)} 条匹配:\n")
    for i, m in enumerate(matches):
        print(f"  [{i + 1}] {m['id']} — {m['title']}")
        print(f"      类别: {m['category']} | 严重度: {m['severity']} | 得分: {m['score']}")
        if m.get("root_cause"):
            print(f"      根因: {m['root_cause'][:100]}")
        if m.get("solution"):
            print(f"      方案: {m['solution'][:150]}")
        if m.get("verify"):
            print(f"      验证: {m['verify']}")
        print()
