"""cjc/kg_health_core.py — A3 知识图谱健康度量: 记录/计算 (拆分阶段3: 自 kg_health.py 拆出)

机械拆分自 kg_health.py L36-290 (含常量 _HEALTH_DIR/_DEFAULT_WINDOW)。
下游 `from ..kg_health import record_lookup/record_build_outcome/compute_metrics`
(engine_core/step4_build/step10_finish/dashboard_data/kb_quality) 经壳 re-export 透传不变。
"""
import os
import json
import yaml
from datetime import datetime, timezone
from collections import Counter, defaultdict

from .config import BUILD_CONTEXT_DIR, GRAPH_DIR
from .utils import log_json
from .io_helpers import load_yaml, save_json, atomic_append_jsonl


# ─── 存储目录 ───

_HEALTH_DIR = os.path.join(BUILD_CONTEXT_DIR, ".kg-health")

_DEFAULT_WINDOW = 50  # 默认分析窗口: 最近 N 次查询


def _ensure_dir():
    os.makedirs(_HEALTH_DIR, exist_ok=True)


# ─── 1. 记录引擎查询 (engine_v2.match_error_v2 调用) ───

def record_lookup(error_msg: str, matches, project=None) -> None:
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


# ─── 2. 记录构建结果 (driver.py Step10 调用) ───

def record_build_outcome(project_id: str, version: str, success, match_ids=None, engine_used=False) -> None:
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


# ─── 3. 计算三类指标 ───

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


# ─── 数据加载 ───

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
