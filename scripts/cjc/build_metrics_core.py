"""cjc/build_metrics_core.py — 构建耗时分析: 记录/报告/预测 (拆分阶段3: 自 build_metrics.py 拆出)

机械拆分自 build_metrics.py L28-363 (含常量 _METRICS_DIR/_DEFAULT_WINDOW)。
下游 `from .build_metrics import record_build` (driver.py) 经壳 re-export 透传不变。
"""
import os
import json
from datetime import datetime, timezone
from collections import defaultdict

from .config import BUILD_CONTEXT_DIR, ARCHIVES_DIR
from .utils import print_status, format_step, log_json
from .io_helpers import load_yaml, atomic_append_jsonl


_METRICS_DIR = os.path.join(BUILD_CONTEXT_DIR, "metrics")
_DEFAULT_WINDOW = 20  # 最近N次构建


def _metrics_path():
    os.makedirs(_METRICS_DIR, exist_ok=True)
    return os.path.join(_METRICS_DIR, "build_history.jsonl")


def record_build(project_id: str, version: str, step_durations, total_duration, status="success") -> None:
    """记录一次完整构建的耗时数据

    参数:
        project_id: 项目ID
        version: 版本号
        step_durations: {step_key: duration_seconds, ...}
        total_duration: 总耗时(秒)
        status: 构建状态
    """
    entry = {
        "project": project_id,
        "version": version,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "status": status,
        "total_duration": round(total_duration, 2),
        "steps": {k: round(v, 2) for k, v in step_durations.items()},
        "step_count": len(step_durations),
    }

    path = _metrics_path()
    atomic_append_jsonl(path, json.dumps(entry, ensure_ascii=False))


def _load_history(project_id=None, limit=_DEFAULT_WINDOW):
    """加载历史构建数据"""
    path = _metrics_path()
    if not os.path.exists(path):
        return []

    records = []
    with open(path) as f:
        for line in f:
            try:
                r = json.loads(line.strip())
                if project_id and r.get("project") != project_id:
                    continue
                records.append(r)
            except json.JSONDecodeError:
                continue

    return records[-limit:]


def generate_report(project_id=None):
    """生成构建性能报告"""
    records = _load_history(project_id, limit=_DEFAULT_WINDOW)

    if not records:
        print_status("无历史构建数据", "WARN")
        print("  至少完成一次构建后自动记录")
        return None

    # 统计
    total_builds = len(records)
    success_builds = sum(1 for r in records if r.get("status") == "success")

    # 平均耗时
    avg_total = sum(r["total_duration"] for r in records) / total_builds if total_builds else 0

    # 步骤级统计
    step_stats = defaultdict(lambda: {"count": 0, "total": 0.0, "min": float('inf'), "max": 0.0})
    for r in records:
        for step, dur in r.get("steps", {}).items():
            s = step_stats[step]
            s["count"] += 1
            s["total"] += dur
            s["min"] = min(s["min"], dur)
            s["max"] = max(s["max"], dur)

    print(format_step("构建性能报告"))
    print(f"  数据: 最近 {total_builds} 次构建 ({success_builds}/{total_builds} 成功)")
    print(f"  平均总耗时: {avg_total:.1f}s")
    print()

    # 步骤耗时分布表
    print(f"  {'步骤':<12} {'次数':>5} {'平均':>8} {'最短':>8} {'最长':>8} {'占比':>8}")
    print(f"  {'─'*12} {'─'*5} {'─'*8} {'─'*8} {'─'*8} {'─'*8}")

    sorted_steps = sorted(step_stats.items(), key=lambda x: x[1]["total"] / x[1]["count"], reverse=True)
    for step, stats in sorted_steps:
        avg = stats["total"] / stats["count"]
        pct = f"{avg / avg_total * 100:.0f}%" if avg_total > 0 else "—"
        print(f"  {step:<12} {stats['count']:>5} {avg:>7.1f}s {stats['min']:>7.1f}s {stats['max']:>7.1f}s {pct:>8}")

    print()
    return {"total": total_builds, "avg": avg_total, "steps": dict(step_stats)}


def detect_anomalies(project_id=None, threshold_pct=30):
    """检测异常变慢的步骤 (最近构建 vs 历史平均)

    参数:
        threshold_pct: 耗时增加超过此百分比视为异常
    """
    records = _load_history(project_id, limit=_DEFAULT_WINDOW)
    if len(records) < 3:
        return []

    # 基线: 前80%记录的平均
    cutoff = max(len(records) * 4 // 5, 2)
    baseline_records = records[:cutoff]
    recent = records[cutoff:]

    # 计算基线
    baseline = defaultdict(list)
    for r in baseline_records:
        for step, dur in r.get("steps", {}).items():
            baseline[step].append(dur)

    anomalies = []
    for r in recent:
        for step, dur in r.get("steps", {}).items():
            if step in baseline and baseline[step]:
                avg_baseline = sum(baseline[step]) / len(baseline[step])
                if avg_baseline > 1 and dur > avg_baseline * (1 + threshold_pct / 100):
                    increase_pct = (dur - avg_baseline) / avg_baseline * 100
                    anomalies.append({
                        "project": r.get("project"),
                        "version": r.get("version"),
                        "step": step,
                        "current": round(dur, 1),
                        "baseline": round(avg_baseline, 1),
                        "increase_pct": round(increase_pct, 0),
                    })

    if anomalies:
        print(format_step("性能异常检测"))
        for a in anomalies:
            print_status(
                f"{a['step']} {a['current']}s vs 基线 {a['baseline']}s (+{a['increase_pct']:.0f}%)",
                "WARN"
            )

    return anomalies


# ─── C3 构建耗时预测 — 基于历史 + 项目规模的轻量回归模型 ───

def estimate_project_size(project_id: str, version: str, src_dir=None) -> None:
    """估算项目规模 (C3)

    返回:
        dict: { "cj_file_count": N, "total_lines": N, "dep_depth": N, "dep_count": N }
    """
    result = {"cj_file_count": 0, "total_lines": 0, "dep_depth": 0, "dep_count": 0}
    if src_dir and os.path.isdir(src_dir):
        for root, dirs, files in os.walk(src_dir):
            dirs[:] = [d for d in dirs if not d.startswith('.') and d != 'target']
            for f in files:
                if f.endswith(('.cj', '.cangjie')):
                    result["cj_file_count"] += 1
                    fp = os.path.join(root, f)
                    try:
                        with open(fp, 'rb') as fh:
                            result["total_lines"] += len(fh.read().splitlines())
                    except (OSError, ValueError) as e:
                        log_json("metrics_warn", {"action": "count_lines", "file": fp, "error": str(e)})
            if "cjpm.toml" in files:
                fp = os.path.join(root, "cjpm.toml")
                try:
                    with open(fp, 'r') as fh:
                        content = fh.read()
                        result["dep_count"] = sum(1 for l in content.split('\n') if 'deps' in l.lower() or 'dependency' in l.lower())
                except (OSError, ValueError) as e:
                    log_json("metrics_warn", {"action": "parse_cjpm_toml", "file": fp, "error": str(e)})
    return result


def predict_duration(project_id: str, version=None, src_dir=None) -> None:
    """预测本次构建的预计耗时

    基于: 同类项目历史平均 + 项目规模 (.cj 文件数) + 依赖深度

    返回:
        dict: { "predicted_total": s, "step_predictions": {}, "confidence": str, ... }
    """
    size = estimate_project_size(project_id, version, src_dir)
    cj_count = size["cj_file_count"]

    history = _load_history(limit=100)
    if not history:
        base = 30.0 + 2.0 * cj_count + 5.0 * size["dep_count"]
        return {
            "predicted_total": round(base, 1),
            "step_predictions": {"Step4": round(base * 0.4, 1)},
            "confidence": "low", "source": "formula",
            "project_size": size, "baseline_count": 0,
        }

    def bucket(c):
        return "small" if c <= 5 else "medium" if c <= 20 else "large"

    buckets = {"small": [], "medium": [], "large": []}
    for r in history:
        sc = r.get("step_count", 5)
        buckets[bucket(sc)].append(r["total_duration"])

    current = bucket(cj_count)
    candidates = buckets[current] or buckets.get("medium") or buckets.get("small") or buckets.get("large")
    source = f"bucket_{current}" if buckets[current] else f"bucket_{current}_fallback"

    if candidates:
        avg = sum(candidates) / len(candidates)
        scale = max(0.3, min(3.0, 1.0 + (cj_count - 5) * 0.05))
        predicted = avg * scale

        step_preds = {}
        for r in history[-5:]:
            for s, d in r.get("steps", {}).items():
                step_preds.setdefault(s, []).append(d)
        step_preds = {s: round(sum(v) / len(v) * scale, 1) for s, v in step_preds.items()}

        conf = "high" if len(candidates) >= 5 else "medium" if len(candidates) >= 2 else "low"
        return {
            "predicted_total": round(predicted, 1),
            "step_predictions": step_preds,
            "confidence": conf, "source": source,
            "project_size": size, "baseline_count": len(candidates),
        }

    return {"predicted_total": 30.0, "step_predictions": {"Step4": 15.0},
            "confidence": "low", "source": "default", "project_size": size, "baseline_count": 0}


def check_duration_anomaly(project_id: str, version: str, actual_duration, src_dir=None) -> None:
    """检查实际耗时与预测的偏差"""
    pred = predict_duration(project_id, version, src_dir)
    if pred["baseline_count"] == 0 and pred["source"] == "default":
        return None
    predicted = pred["predicted_total"]
    if predicted <= 0:
        return None
    deviation = (actual_duration - predicted) / predicted * 100
    if abs(deviation) < 15:
        return {"is_anomaly": False, "deviation_pct": round(deviation)}
    severity = "critical" if deviation > 100 else "warning" if deviation > 30 else "info"
    label = "慢" if deviation > 0 else "快"
    return {
        "is_anomaly": abs(deviation) >= 15,
        "predicted": round(predicted, 1),
        "actual": round(actual_duration, 1),
        "deviation_pct": round(deviation),
        "severity": severity,
        "message": f"比预期{label} {abs(deviation):.0f}% (预期 {predicted:.0f}s, 实际 {actual_duration:.0f}s)",
    }


def _read_manifest_src_dir(project_id: str, version="latest") -> None:
    """从 manifest 读取 src_dir"""
    try:
        from .registry import _resolve_project_path
        pp = _resolve_project_path(project_id)
        if version == "latest":
            versions = [d for d in os.listdir(pp) if os.path.isdir(os.path.join(pp, d))]
            version = sorted(versions)[-1] if versions else "latest"
        vp = os.path.join(pp, version)
        mf = os.path.join(vp, "manifest.yaml")
        if os.path.exists(mf):
            m = load_yaml(mf)
            src = m.get("build_config", {}).get("src_dir", "")
            if src and os.path.isdir(src):
                return src
            src_path = os.path.join(vp, "src")
            if os.path.isdir(src_path):
                return src_path
    except Exception as e:
        log_json("metrics_warn", {"action": "resolve_src_dir", "project": project_id, "error": str(e)})
    return None


# ─── F3 并行效率报告 — Step5/6/7 并行组加速比 ───

def parallel_efficiency_report(project_id=None, limit=20):
    """计算 Step5/6/7 并行组的实际加速比和效率

    返回:
        dict: {"analyzed_builds": N, "avg_speedup": 2.1, ...}
    """
    records = _load_history(project_id, limit=limit)
    precs = []
    for r in records:
        steps = r.get("steps", {})
        if "Step5" in steps and "Step6" in steps and "Step7" in steps:
            serial = steps["Step5"] + steps["Step6"] + steps["Step7"]
            par = max(steps["Step5"], steps["Step6"], steps["Step7"])
            if par > 0:
                precs.append(dict(
                    project=r.get("project", "?"), version=r.get("version", "?"),
                    Step5=steps["Step5"], Step6=steps["Step6"], Step7=steps["Step7"],
                    serial=round(serial, 1), parallel=round(par, 1),
                    speedup=round(serial / par, 2), time_saved=round(serial - par, 1),
                ))
    if not precs:
        return {"analyzed_builds": 0}
    n, avg_spd = len(precs), sum(r["speedup"] for r in precs) / len(precs)
    return dict(
        analyzed_builds=n,
        avg_speedup=round(avg_spd, 2),
        avg_efficiency=round(avg_spd / 3, 2),
        avg_serial=round(sum(r["serial"] for r in precs) / n, 1),
        avg_parallel=round(sum(r["parallel"] for r in precs) / n, 1),
        avg_time_saved=round(sum(r["time_saved"] for r in precs) / n, 1),
        latest=precs[-1], records=precs[-5:],
    )
