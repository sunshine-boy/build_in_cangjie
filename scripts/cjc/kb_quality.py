"""
cjc/kb_quality.py — 知识图谱质量管理
======================================
管理知识图谱条目的质量：验证、升级、统计。

功能:
  graph validate    校验 KV↔MD 配套、字段完整性
  graph promote     将草稿升级为正式条目
  graph metrics     知识图谱质量度量
"""

import os
import sys
import json
from datetime import datetime
from collections import Counter, defaultdict

from .config import GRAPH_DIR, DOC_DIR
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import load_yaml, save_yaml, save_text, load_text


# ============================================================
#  validate — 校验一致性
# ============================================================

def _validate_entry(eid, kv_path, md_path):
    """验证单个知识条目的一致性
    
    Returns: (is_valid, issues_list)
    """
    issues = []
    
    # 检查 KV 文件
    if not os.path.exists(kv_path):
        return False, ["KV 文件缺失"]
    
    kv = load_yaml(kv_path)
    
    # 必需字段
    required = ["id", "title", "category", "severity", "match_keywords", "root_cause", "solution"]
    for field in required:
        if field not in kv or not kv.get(field):
            issues.append(f"缺少必需字段: {field}")
    
    # 分类合法性
    valid_categories = ["compile", "link", "platform", "dependency", "toolchain", "runtime"]
    if kv.get("category") and kv["category"] not in valid_categories:
        issues.append(f"非法分类: {kv['category']}")
    
    # 严重度合法性
    if kv.get("severity") and kv["severity"] not in ("error", "warning"):
        issues.append(f"非法严重度: {kv['severity']}")
    
    # 检查 MD 文件
    if not os.path.exists(md_path):
        issues.append("MD 文档缺失")
    else:
        md_content = load_text(md_path)
        # 检测未填写的 FIXME 模板占位
        fixme_count = md_content.count("<!-- FIXME:")
        if fixme_count > 0:
            issues.append(f"MD 含 {fixme_count} 个 FIXME 待补全标记")
    
    # 可选字段 — 建议补全但不阻塞
    optional = ["error_pattern", "verification"]
    for field in optional:
        if field not in kv or not kv.get(field):
            issues.append(f"建议补全可选字段: {field}")
    
    # ID 一致性
    if kv.get("id") != eid:
        issues.append(f"KV 中 ID ({kv.get('id')}) 与文件名 ({eid}) 不匹配")
    
    return len(issues) == 0, issues


def cmd_graph_validate(args: list) -> None:
    """graph validate — 校验所有知识条目"""
    print(format_step("知识图谱完整性校验"))
    
    if not os.path.exists(GRAPH_DIR):
        print_status("❌ 知识图谱目录不存在", "ERROR")
        return
    
    kv_files = sorted([f for f in os.listdir(GRAPH_DIR)
                       if f.endswith(".kv") and not f.startswith("_") and f != "_template.kv"])
    
    total = len(kv_files)
    passed = 0
    failed = 0
    all_issues = {}
    
    for kv_file in kv_files:
        eid = kv_file.replace(".kv", "")
        kv_path = os.path.join(GRAPH_DIR, kv_file)
        md_path = os.path.join(DOC_DIR, f"{eid}.md")
        
        is_valid, issues = _validate_entry(eid, kv_path, md_path)
        if is_valid:
            passed += 1
        else:
            failed += 1
            all_issues[eid] = issues
    
    print(f"\n  总计: {total} 条")
    print(f"  ✅ 通过: {passed}")
    print(f"  ❌ 失败: {failed}")
    
    if failed > 0:
        print("\n  问题条目:")
        for eid, issues in sorted(all_issues.items()):
            print(f"    {eid}: {'; '.join(issues)}")
    
    return passed == total


def cmd_graph_metrics(args: list) -> None:
    """graph metrics — 知识图谱质量度量"""
    print(format_step("知识图谱质量度量"))
    
    if not os.path.exists(GRAPH_DIR):
        print_status("❌ 知识图谱目录不存在", "ERROR")
        return
    
    # 加载索引
    index_path = os.path.join(GRAPH_DIR, "index.tsv")
    if not os.path.exists(index_path):
        print_status("❌ index.tsv 不存在", "ERROR")
        return
    
    from .kg_index import load_index as _load_index
    entries = _load_index()
    
    # 类别分布
    cats = Counter(e.get("category", "unknown") for e in entries)
    severities = Counter(e.get("severity", "unknown") for e in entries)
    
    # 计算 KV 文件大小
    kv_sizes = {}
    for f in os.listdir(GRAPH_DIR):
        if f.endswith(".kv") and not f.startswith("_"):
            fp = os.path.join(GRAPH_DIR, f)
            kv_sizes[f.replace(".kv", "")] = os.path.getsize(fp)
    
    avg_size = sum(kv_sizes.values()) / max(len(kv_sizes), 1)
    
    print(f"\n  基础统计:")
    print(f"    总条目: {len(entries)}")
    print(f"    总 KV 大小: {sum(kv_sizes.values())} bytes")
    print(f"    平均 KV 大小: {avg_size:.0f} bytes")
    
    print(f"\n  类别分布:")
    for cat, count in cats.most_common():
        pct = count / max(len(entries), 1) * 100
        bar = "█" * int(pct / 5) + "░" * (20 - int(pct / 5))
        print(f"    {cat:12s} {bar} {count:3d} ({pct:4.1f}%)")
    
    print(f"\n  严重度分布:")
    for sev, count in severities.most_common():
        print(f"    {sev:8s}: {count}")
    
    # 最大的 5 个 KV
    print(f"\n  最大 KV 文件 (TOP 5):")
    for eid, size in sorted(kv_sizes.items(), key=lambda x: -x[1])[:5]:
        print(f"    {eid}: {size} bytes")
    
    # A3 健康度量 (如有数据)
    print()
    try:
        from .kg_health import compute_metrics
        health = compute_metrics()
        if health["coverage"]["total_lookups"] > 0:
            print(f"\n  A3 健康度量 (最近 {health['coverage']['total_lookups']} 次查询):")
            print(f"    覆盖率: {health['coverage']['rate']*100:.1f}% ({health['coverage']['matched_lookups']}/{health['coverage']['total_lookups']})")
            print(f"    衰减率: {health['decay']['stagnant_ratio']*100:.1f}% ({health['decay']['stagnant_entries']} 条停滞)")
            print(f"    准确率: {health['accuracy']['rate']*100:.1f}% ({health['accuracy']['successful_builds']}/{health['accuracy']['total_builds_with_matches']})")
    except Exception as e:
        log_json("kb_quality_warn", {"action": "print_health", "error": str(e)})


# ============================================================
#  promote — 草稿升级
# ============================================================

def cmd_graph_promote(args: list) -> None:
    """graph promote <draft_id> — 将草稿提升为正式条目
    
    用法:
      cjc-run.py graph promote DRAFT-001      自动分配 ID
      cjc-run.py graph promote DRAFT-001 C055  指定目标 ID
    """
    if len(args) < 1:
        print("用法: cjc-run.py graph promote <draft_id> [target_id]")
        sys.exit(1)
    
    draft_id = args[0]
    target_id = args[1] if len(args) > 1 else None
    
    draft_dir = os.path.join(GRAPH_DIR, "draft")
    draft_kv = os.path.join(draft_dir, f"{draft_id}.kv")
    draft_md = os.path.join(draft_dir, f"{draft_id}.md")
    
    if not os.path.exists(draft_kv):
        print_status(f"草稿不存在: {draft_kv}", "ERROR")
        sys.exit(1)
    
    # 自动分配 ID
    if not target_id:
        from .patch_pipeline import _next_patch_number as _next_id
        # 找出下一个可用的 C 编号
        existing = set()
        for f in os.listdir(GRAPH_DIR):
            if f.endswith(".kv") and f[0] == 'C':
                try:
                    existing.add(int(f[1:].replace(".kv", "")))
                except ValueError:
                    continue
        # 按类别寻找空位
        # 先试 compile 域
        for cat_range in [(1, 99), (100, 199), (200, 299), (300, 399), (400, 499), (500, 599)]:
            for n in range(cat_range[0], cat_range[1] + 1):
                if n not in existing:
                    # 检查 KV 文件是否存在
                    test_kv = os.path.join(GRAPH_DIR, f"C{n:03d}.kv")
                    if not os.path.exists(test_kv):
                        target_id = f"C{n:03d}"
                        break
            if target_id:
                break
    
    if not target_id:
        print_status("无法分配新 ID（所有编号已用）", "ERROR")
        sys.exit(1)
    
    # 复制 KV
    target_kv = os.path.join(GRAPH_DIR, f"{target_id}.kv")
    kv_data = load_yaml(draft_kv)
    kv_data["id"] = target_id
    kv_data["promoted_at"] = timestamp()
    save_yaml(target_kv, kv_data)
    
    # 复制 MD（如存在）
    if os.path.exists(draft_md):
        target_md = os.path.join(DOC_DIR, f"{target_id}.md")
        md_content = load_text(draft_md)
        save_text(target_md, md_content)
    
    # 更新 index.tsv
    index_path = os.path.join(GRAPH_DIR, "index.tsv")
    if os.path.exists(index_path):
        with open(index_path, "r", encoding="utf-8") as f:
            lines = f.read().strip().split("\n")
        
        headers = lines[0].split("\t")
        new_row = "\t".join([
            target_id,
            kv_data.get("category", "compile"),
            kv_data.get("severity", "error"),
            kv_data.get("match_keywords", ""),
            kv_data.get("title", ""),
            f"doc/{target_id}.md",
            kv_data.get("principles", ""),
        ])
        lines.append(new_row)
        
        with open(index_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    
    print_status(f"草稿 {draft_id} → 正式条目 {target_id}", "OK")
    print_status(f"  KV: {target_kv}", "INFO")
    print_status(f"  MD: {os.path.join(DOC_DIR, f'{target_id}.md')}", "INFO")
