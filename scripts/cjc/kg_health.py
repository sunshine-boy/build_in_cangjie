"""
cjc/kg_health.py — A3 知识图谱健康度量
========================================
三类核心指标:
  1. 覆盖率 (Coverage)    — 近 N 次 engine 查询中命中图谱的比例
  2. 衰减率 (Decay)       — 各条目被查询的频次分布 (低频条目占比)
  3. 准确率 (Accuracy)    — 命中条目后构建是否成功 (正向验证)

数据存储:
  .build-contexts/.kg-health/lookups.jsonl   — 每次引擎查询记录
  .build-contexts/.kg-health/outcomes.jsonl  — 构建结果记录
  .build-contexts/.kg-health/entry_stats.json — 逐条目累积统计
"""

import os
import sys
import json
import yaml
from datetime import datetime, timezone
from collections import Counter, defaultdict

from .config import BUILD_CONTEXT_DIR, GRAPH_DIR
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import load_yaml, save_json, atomic_append_jsonl


# ================================================================
#  存储目录
# ================================================================

_HEALTH_DIR = os.path.join(BUILD_CONTEXT_DIR, ".kg-health")

_DEFAULT_WINDOW = 50  # 默认分析窗口: 最近 N 次查询


def _ensure_dir():
    os.makedirs(_HEALTH_DIR, exist_ok=True)


# ================================================================
#  1. 记录引擎查询 (engine_v2.match_error_v2 调用)
# ================================================================

def record_lookup(error_msg, matches, project=None):
    """记录一次引擎查询结果
    
    参数:
        error_msg: 被查询的错误消息
        matches: match_error_v2 返回值 (列表)
        project: 来源项目 (可选)
    """
    match_ids = [m.get("id", "?") for m in matches]
    high_conf = sum(1 for m in matches if m.get("confidence") == "high")
    medium_conf = sum(1 for m in matches if m.get("confidence") == "medium")
    rag_count = sum(1 for m in matches if m.get("rag_source"))

    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "error_preview": error_msg[:200],
        "matched": len(matches) > 0,
        "match_count": len(matches),
        "match_ids": match_ids,
        "high_conf_count": high_conf,
        "medium_conf_count": medium_conf,
        "rag_count": rag_count,
        "project": project or "",
    }

    _ensure_dir()
    path = os.path.join(_HEALTH_DIR, "lookups.jsonl")
    atomic_append_jsonl(path, json.dumps(entry, ensure_ascii=False))

    # 更新逐条目统计
    _update_entry_stats(match_ids)


def _update_entry_stats(match_ids):
    """更新逐条目累积统计 (频次 + 最后查询时间)"""
    stats_path = os.path.join(_HEALTH_DIR, "entry_stats.json")
    now = datetime.now(timezone.utc).isoformat()

    if os.path.exists(stats_path):
        try:
            stats = load_yaml(stats_path)  # YAML 兼容 JSON
        except (OSError, yaml.YAMLError) as e:
            log_json("kg_health_warn", {"action": "load_stats_record_lookup", "error": str(e)})
            stats = {}
    else:
        stats = {}

    for eid in match_ids:
        if eid not in stats:
            stats[eid] = {"lookup_count": 0, "last_lookup": "", "hit_count": 0}
        stats[eid]["lookup_count"] += 1
        stats[eid]["last_lookup"] = now

    save_json(stats_path, stats)


# ================================================================
#  2. 记录构建结果 (driver.py Step10 调用)
# ================================================================

def record_build_outcome(project_id, version, success, match_ids=None, engine_used=False):
    """记录一次构建的结果 (用于准确率计算)
    
    参数:
        project_id: 项目 ID
        version: 版本号
        success: 构建是否成功
        match_ids: 本次构建中 engine 匹配到的条目列表
        engine_used: 本次构建是否使用了 engine
    """
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "project": project_id,
        "version": version,
        "success": success,
        "match_ids": match_ids or [],
        "match_count": len(match_ids or []),
        "engine_used": engine_used,
    }

    _ensure_dir()
    path = os.path.join(_HEALTH_DIR, "outcomes.jsonl")
    atomic_append_jsonl(path, json.dumps(entry, ensure_ascii=False))

    # 如果构建成功且有关联匹配条目 → 增加条目的 hit_count
    if success and match_ids:
        _update_entry_hits(match_ids)


def _update_entry_hits(match_ids):
    """增加条目的命中计数 (准确率 = hit_count / lookup_count)"""
    stats_path = os.path.join(_HEALTH_DIR, "entry_stats.json")
    if not os.path.exists(stats_path):
        return

    try:
        stats = load_yaml(stats_path)
    except (OSError, yaml.YAMLError) as e:
        log_json("kg_health_warn", {"action": "load_stats_record_hit", "error": str(e)})
        return

    for eid in match_ids:
        if eid in stats:
            stats[eid]["hit_count"] = stats[eid].get("hit_count", 0) + 1

    save_json(stats_path, stats)


# ================================================================
#  3. 计算三类指标
# ================================================================

def compute_metrics(lookups_window=_DEFAULT_WINDOW):
    """计算知识图谱健康度量三类指标
    
    返回:
        dict: {
            "coverage": { "rate": 0.xx, "total_lookups": N, "matched_lookups": N },
            "decay":    { "stagnant_ratio": 0.xx, "total_entries": N, "active_entries": N, ... },
            "accuracy": { "rate": 0.xx, "total_matches": N, "success_matches": N },
        }
    """
    _ensure_dir()
    result = {"coverage": {}, "decay": {}, "accuracy": {}}

    # --- 覆盖率: 最近 N 次查询中命中的比例 ---
    lookups = _load_lookups(limit=lookups_window)
    total = len(lookups)
    matched = sum(1 for r in lookups if r.get("matched"))
    result["coverage"] = {
        "rate": round(matched / max(total, 1), 3),
        "total_lookups": total,
        "matched_lookups": matched,
        "missed_lookups": total - matched,
    }

    # --- 衰减率: 低频条目占比 ---
    stats = _load_entry_stats()
    total_entries = len(stats)
    if total_entries > 0:
        # 活跃条目: lookups_window 周期内至少被查询 1 次
        active = sum(1 for v in stats.values() if v.get("lookup_count", 0) > 0)
        # 衰减条目 = 总条目 - 活跃条目 (或者最近窗口内查询=0)
        # 用累计 lookup 次数分布来算: 低频条目 (<=2 次累计查询)
        low_freq = sum(1 for v in stats.values() if v.get("lookup_count", 0) <= 2)

        # 按最后查询时间排序
        sorted_by_last = sorted(stats.items(), key=lambda x: x[1].get("last_lookup", ""))

        result["decay"] = {
            "total_entries": total_entries,
            "active_entries": active,
            "stagnant_entries": total_entries - active,
            "low_freq_entries": low_freq,
            "stagnant_ratio": round((total_entries - active) / max(total_entries, 1), 3),
            "low_freq_ratio": round(low_freq / max(total_entries, 1), 3),
            "top_used": sorted(stats.items(), key=lambda x: -x[1].get("lookup_count", 0))[:5],
            "least_used": sorted_by_last[:5] if len(sorted_by_last) >= 5 else sorted_by_last,
        }
    else:
        result["decay"] = {
            "total_entries": 0,
            "active_entries": 0,
            "stagnant_entries": 0,
            "low_freq_entries": 0,
            "stagnant_ratio": 0,
            "low_freq_ratio": 0,
            "top_used": [],
            "least_used": [],
        }

    # --- 准确率: 命中条目后构建成功的比例 ---
    outcomes = _load_outcomes(limit=lookups_window)
    engine_outcomes = [o for o in outcomes if o.get("engine_used") and o.get("match_count", 0) > 0]
    total_engine = len(engine_outcomes)
    success_engine = sum(1 for o in engine_outcomes if o.get("success"))
    result["accuracy"] = {
        "rate": round(success_engine / max(total_engine, 1), 3),
        "total_builds_with_matches": total_engine,
        "successful_builds": success_engine,
        "failed_builds": total_engine - success_engine,
    }

    # --- 按条目的准确率 ---
    entry_accuracy = {}
    for eid, s in stats.items():
        total_lk = s.get("lookup_count", 0)
        total_hit = s.get("hit_count", 0)
        if total_lk > 0:
            entry_accuracy[eid] = {
                "lookup_count": total_lk,
                "hit_count": total_hit,
                "accuracy": round(total_hit / total_lk, 3),
            }
    result["entry_accuracy"] = dict(
        sorted(entry_accuracy.items(), key=lambda x: x[1]["accuracy"])[:10]
    )

    return result


# ================================================================
#  数据加载
# ================================================================

def _load_lookups(limit=_DEFAULT_WINDOW):
    """加载最近 N 条查询记录"""
    path = os.path.join(_HEALTH_DIR, "lookups.jsonl")
    if not os.path.exists(path):
        return []

    records = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            try:
                records.append(json.loads(line.strip()))
            except json.JSONDecodeError:
                continue
    return records[-limit:]


def _load_outcomes(limit=_DEFAULT_WINDOW):
    """加载最近 N 条构建结果记录"""
    path = os.path.join(_HEALTH_DIR, "outcomes.jsonl")
    if not os.path.exists(path):
        return []

    records = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            try:
                records.append(json.loads(line.strip()))
            except json.JSONDecodeError:
                continue
    return records[-limit:]


def _load_entry_stats():
    """加载逐条目统计"""
    path = os.path.join(_HEALTH_DIR, "entry_stats.json")
    if not os.path.exists(path):
        return {}
    try:
        return load_yaml(path)
    except (OSError, yaml.YAMLError) as e:
        log_json("kg_health_warn", {"action": "load_entry_stats", "error": str(e)})
        return {}


# ================================================================
#  4. CLI 入口
# ================================================================

def cmd_kg_health(args):
    """CLI 入口: cjc-run.py kg-health [metrics|lookups|outcomes|reset]
    
    用法:
      cjc-run.py kg-health         显示三类健康度量
      cjc-run.py kg-health lookups 查看最近查询记录
      cjc-run.py kg-health outcomes 查看最近构建结果
    """
    subcmd = args[0] if args else "metrics"

    if subcmd == "metrics" or subcmd == "health":
        _show_metrics()
    elif subcmd == "lookups":
        _show_lookups()
    elif subcmd == "outcomes":
        _show_outcomes()
    else:
        print(f"未知子命令: {subcmd}")
        print("  用法: cjc-run.py kg-health [metrics|lookups|outcomes]")


def _show_metrics():
    """展示知识图谱健康度"""
    metrics = compute_metrics()

    print(format_step("📊 知识图谱健康度量"))
    print()

    # 覆盖率
    cov = metrics["coverage"]
    cov_bar = _bar(cov.get("rate", 0) * 100, 20)
    print(f"  1️⃣  覆盖率 (最近 {cov['total_lookups']} 次查询)")
    print(f"     {cov_bar}  {cov['matched_lookups']}/{cov['total_lookups']} 命中 ({cov['rate']*100:.1f}%)")
    if cov.get("missed_lookups", 0) > 0:
        print(f"     未命中: {cov['missed_lookups']} 次 (建议补充知识图谱)")
    print()

    # 衰减率
    dec = metrics["decay"]
    if dec["total_entries"] > 0:
        act_bar = _bar((dec["active_entries"] / max(dec["total_entries"], 1)) * 100, 20)
        print(f"  2️⃣  衰减率 (共 {dec['total_entries']} 个条目)")
        print(f"     {act_bar}  活跃 {dec['active_entries']} / 停滞 {dec['stagnant_entries']}")
        print(f"     低频条目占比: {dec['low_freq_ratio']*100:.1f}% ({dec['low_freq_entries']} 个 ≤2 次)")
        if dec.get("top_used"):
            print(f"     最常用 TOP 3:")
            for eid, v in dec["top_used"][:3]:
                print(f"       {eid}: 查询 {v['lookup_count']} 次 (最近: {v.get('last_lookup', '?')[:10]})")
        if dec.get("least_used"):
            print(f"     最久未用:")
            for eid, v in dec["least_used"][:3]:
                print(f"       {eid}: 最后查询 {v.get('last_lookup', '?')[:10]}")
    else:
        print(f"  2️⃣  衰减率: 无条目统计 (尚无查询数据)")
    print()

    # 准确率
    acc = metrics["accuracy"]
    acc_bar = _bar(acc.get("rate", 0) * 100, 20)
    print(f"  3️⃣  准确率 (最近 {acc['total_builds_with_matches']} 次有匹配的构建)")
    print(f"     {acc_bar}  成功 {acc['successful_builds']} / 失败 {acc['failed_builds']} ({acc['rate']*100:.1f}%)")
    if metrics.get("entry_accuracy"):
        print(f"     低准确率条目 (需复审):")
        for eid, ea in list(metrics["entry_accuracy"].items())[:5]:
            if ea["accuracy"] < 0.5:
                print(f"       {eid}: 查询 {ea['lookup_count']} 次, 命中 {ea['hit_count']} 次 ({ea['accuracy']*100:.0f}%)")
    print()

    log_json("kg_health", {
        "coverage_rate": cov["rate"],
        "stagnant_ratio": dec.get("stagnant_ratio", 0),
        "accuracy_rate": acc["rate"],
        "total_lookups": cov["total_lookups"],
        "total_entries": dec["total_entries"],
    })


def _show_lookups():
    """展示最近查询记录"""
    records = _load_lookups(limit=20)
    if not records:
        print_status("无查询记录", "INFO")
        return
    print(format_step("最近引擎查询"))
    for r in reversed(records):
        icon = "✅" if r.get("matched") else "❌"
        project = f" [{r.get('project', '?')}]" if r.get("project") else ""
        ids = ", ".join(r.get("match_ids", [])) if r.get("matched") else "-"
        print(f"  {icon} {r.get('timestamp', '?')[:19]}{project}")
        print(f"     错误: {r.get('error_preview', '')[:80]}")
        print(f"     匹配: {ids} ({r.get('match_count', 0)} 条)")
        print()


def _show_outcomes():
    """展示最近构建结果"""
    records = _load_outcomes(limit=20)
    if not records:
        print_status("无构建结果记录", "INFO")
        return
    print(format_step("最近构建结果"))
    for r in reversed(records):
        icon = "✅" if r.get("success") else "❌"
        ids = ", ".join(r.get("match_ids", [])) if r.get("match_ids") else "-"
        project = f"{r.get('project', '?')} v{r.get('version', '?')}"
        print(f"  {icon} {project} | 匹配: {ids} | engine: {'是' if r.get('engine_used') else '否'}")
    print()


def _bar(pct, width=20):
    """生成 ASCII 进度条"""
    filled = int(pct / 100 * width)
    return "█" * filled + "░" * (width - filled)
