"""
cjc/dashboard_data.py — 仪表盘数据采集层
==========================================
从 dashboard.py 拆分 (P0-2): 8 个 _count_*/_load_* 数据采集函数,
纯数据加载, 零 HTML 渲染。被 dashboard.py 编排入口调用。

依赖: L0 (config/io_helpers) + L1 (kg_index) + L2 (kg_health/agent_runner)
"""
import os
import json
import yaml
from collections import Counter

from .config import ARCHIVES_DIR, GRAPH_DIR, DOC_DIR, BUILD_CONTEXT_DIR
from .utils import log_json
from .io_helpers import load_yaml


# ─── 基础计数 ───────────────────────────────────────────────────

def _count_projects():
    """统计归档项目数"""
    if not os.path.isdir(ARCHIVES_DIR):
        return 0
    count = 0
    for ns in os.listdir(ARCHIVES_DIR):
        ns_path = os.path.join(ARCHIVES_DIR, ns)
        if not os.path.isdir(ns_path) or ns.startswith(".") or ns == "standard":
            continue
        for proj in os.listdir(ns_path):
            if os.path.isdir(os.path.join(ns_path, proj)):
                count += 1
    return count


def _count_knowledge():
    """统计知识图谱 KV/MD 条目数"""
    kv_dir, md_dir = GRAPH_DIR, DOC_DIR
    kv = sum(1 for f in os.listdir(kv_dir) if f.endswith(".kv")) if os.path.isdir(kv_dir) else 0
    md = sum(1 for f in os.listdir(md_dir) if f.endswith(".md")) if os.path.isdir(md_dir) else 0
    return kv, md


def _load_metrics():
    """加载构建次数与上次构建时间"""
    metrics_path = os.path.join(BUILD_CONTEXT_DIR, "metrics", "build_history.jsonl")
    if not os.path.exists(metrics_path):
        return 0, "—"
    count = 0
    last = "—"
    try:
        with open(metrics_path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    count += 1
                    try:
                        last = json.loads(line).get("timestamp", last)
                    except (json.JSONDecodeError, OSError):
                        pass
    except OSError as e:
        log_json("dashboard_warn", {"action": "load_metrics", "error": str(e)})
        return 0, "—"
    return count, last


def _load_kg_health_metrics():
    """加载知识图谱健康度指标 (A3)"""
    try:
        from .kg_health import compute_metrics
        return compute_metrics(lookups_window=50)
    except Exception as e:  # kg_health 内部计算异常不可控, 保留 broad 但加日志
        log_json("dashboard_warn", {"action": "load_kg_health", "error": str(e)})
        return None


def _load_agent_topology():
    """加载 Agent 拓扑数据 (B1)"""
    try:
        from .agent_runner import _agent_task_summary
        return _agent_task_summary()
    except Exception as e:  # agent_runner 内部异常不可控, 保留 broad 但加日志
        log_json("dashboard_warn", {"action": "load_agent_topology", "error": str(e)})
        return None


# ─── E1 增强面板数据 ────────────────────────────────────────────

def _load_build_heatmap_data(days=30):
    """加载近 N 天构建热力图数据"""
    metrics_path = os.path.join(BUILD_CONTEXT_DIR, "metrics", "build_history.jsonl")
    if not os.path.exists(metrics_path):
        return []
    counts = Counter()
    try:
        with open(metrics_path, encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                    day = rec.get("timestamp", "")[:10]
                    if day:
                        counts[day] += 1
                except (json.JSONDecodeError, OSError):
                    continue
    except OSError as e:
        log_json("dashboard_warn", {"action": "load_heatmap", "error": str(e)})
        return []

    from datetime import datetime, timedelta
    today = datetime.now().date()
    result = []
    for i in range(days):
        d = today - timedelta(days=i)
        dstr = d.strftime("%Y-%m-%d")
        result.append({"full": dstr, "count": counts.get(dstr, 0)})
    return list(reversed(result))


def _load_error_distribution():
    """加载错误类型分布数据

    从 knowledge/graph/index.tsv 按 category 统计。

    Returns:
        dict: {"compile": 99, "link": 15, ...}
    """
    try:
        from .kg_index import load_index as _load_index
        entries = _load_index()
        dist = Counter(e.get("category", "unknown") for e in entries)
        return dict(dist.most_common())
    except (ImportError, OSError, ValueError) as e:  # 模块/文件/解析失败 → 降级空分布
        log_json("dashboard_warn", {"action": "load_category_dist", "error": str(e)})
        return {}


def _load_kg_growth_data():
    """加载知识图谱增长曲线 (按月)"""
    if not os.path.isdir(GRAPH_DIR):
        return []
    month_counts = Counter()
    for f in os.listdir(GRAPH_DIR):
        if not f.endswith(".kv"):
            continue
        kv_path = os.path.join(GRAPH_DIR, f)
        try:
            data = load_yaml(kv_path)
            ts = data.get("created_at") or data.get("updated_at") or ""
            month = ts[:7]
            if month:
                month_counts[month] += 1
        except (OSError, yaml.YAMLError) as e:
            log_json("dashboard_warn", {"action": "load_kg_growth", "file": f, "error": str(e)})
            continue

    if not month_counts:
        return []

    months = sorted(month_counts.keys())
    cumulative = 0
    result = []
    for m in months:
        cumulative += month_counts[m]
        result.append({"month": m, "count": month_counts[m], "cumulative": cumulative})
    return result


# ─── F1 Gantt 数据 ─────────────────────────────────────────────

def _load_build_gantt_data():
    """加载最近一次构建的步骤耗时, 用于 Gantt 图"""
    metrics_path = os.path.join(BUILD_CONTEXT_DIR, "metrics", "build_history.jsonl")
    if not os.path.exists(metrics_path):
        return None
    last_record = None
    try:
        with open(metrics_path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    try:
                        last_record = json.loads(line)
                    except (json.JSONDecodeError, OSError):
                        continue
    except OSError as e:
        log_json("dashboard_warn", {"action": "load_gantt", "error": str(e)})
        return None

    if not last_record or not last_record.get("step_durations"):
        return None

    steps = []
    for step_name, duration in last_record["step_durations"].items():
        steps.append({"name": step_name, "duration": float(duration)})
    return {
        "project": last_record.get("project_id", "?"),
        "version": last_record.get("version", "?"),
        "timestamp": last_record.get("timestamp", "?"),
        "total": last_record.get("total_elapsed", sum(s["duration"] for s in steps)),
        "steps": steps,
    }


def _get_project_status(project_id: str, proj_path) -> None:
    """获取项目构建状态"""
    statuses = []
    for ver in os.listdir(proj_path):
        ver_path = os.path.join(proj_path, ver)
        if not os.path.isdir(ver_path):
            continue
        manifest = os.path.join(ver_path, "manifest.yaml")
        if os.path.exists(manifest):
            try:
                m = load_yaml(manifest)
                statuses.append({
                    "version": ver,
                    "status": m.get("build_status", "unknown"),
                    "gates": m.get("quality_gates", {}),
                })
            except (OSError, yaml.YAMLError) as e:
                log_json("dashboard_warn", {"action": "load_manifest_status", "project": project_id, "error": str(e)})
    return statuses
