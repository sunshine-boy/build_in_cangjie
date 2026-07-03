"""
cjc/build_metrics.py — 构建耗时分析与趋势监测
================================================
记录每次构建的步骤级耗时，生成性能报告和异常检测。

功能:
  - record_build(): 记录单次构建耗时数据
  - generate_report(): 生成构建性能报告
  - detect_anomalies(): 检测异常变慢的步骤
"""

import os
import json
import sys
from datetime import datetime, timezone
from collections import defaultdict

from .config import BUILD_CONTEXT_DIR, ARCHIVES_DIR
from .utils import print_status, format_step, timestamp, load_yaml


_METRICS_DIR = os.path.join(BUILD_CONTEXT_DIR, "metrics")
_DEFAULT_WINDOW = 20  # 最近N次构建


def _metrics_path():
    os.makedirs(_METRICS_DIR, exist_ok=True)
    return os.path.join(_METRICS_DIR, "build_history.jsonl")


def record_build(project_id, version, step_durations, total_duration, status="success"):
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
    with open(path, 'a') as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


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


def cmd_metrics(args):
    """CLI 入口: cjc-run.py metrics [report|anomalies|history]"""
    subcmd = args[0] if args else "report"
    project_id = args[1] if len(args) > 1 else None
    
    if subcmd == "anomalies" or subcmd == "check":
        anomalies = detect_anomalies(project_id)
        if not anomalies:
            print_status("未检测到性能异常", "OK")
    
    elif subcmd == "history":
        records = _load_history(project_id, limit=50)
        if not records:
            print_status("无历史数据", "WARN")
            return
        print(f"\n  最近 {len(records)} 次构建:")
        for r in records:
            status_icon = "✅" if r.get("status") == "success" else "❌"
            print(f"    {status_icon} {r['project']} v{r['version']} — {r['total_duration']}s ({r['timestamp'][:16]})")
    
    else:  # report
        generate_report(project_id)
