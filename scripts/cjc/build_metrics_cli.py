"""cjc/build_metrics_cli.py — 构建耗时分析: CLI 入口 (拆分阶段3: 自 build_metrics.py 拆出)

机械拆分自 build_metrics.py L306-407 (cmd_metrics_prediction/cmd_metrics_parallel/cmd_metrics)。
下游 `from .build_metrics import cmd_metrics` (cjc-run.py) 经壳 re-export 透传不变。
依赖 build_metrics_core 的 generate_report/detect_anomalies/_load_history/
predict_duration/parallel_efficiency_report/_read_manifest_src_dir。
"""
import sys

from .utils import print_status
from .build_metrics_core import (
    generate_report, detect_anomalies, _load_history,
    predict_duration, parallel_efficiency_report, _read_manifest_src_dir,
)


def cmd_metrics_prediction(args: list) -> None:
    """CLI: cjc-run.py metrics predict <project> [version]"""
    if len(args) < 1:
        print("用法: cjc-run.py metrics predict <project> [version]")
        return
    project_id = args[0]
    version = args[1] if len(args) > 1 else "latest"
    src_dir = _read_manifest_src_dir(project_id, version)
    pred = predict_duration(project_id, version, src_dir)
    print(f"\n  ⏱  {project_id} v{version} 构建耗时预测")
    print(f"  {'─' * 50}")
    print(f"  预计总耗时: {pred['predicted_total']:.0f}s  置信度: {pred['confidence']}")
    print(f"  基准:       {pred['source']} ({pred['baseline_count']} 次构建)")
    print(f"  项目规模:   {pred['project_size']['cj_file_count']} .cj 文件, {pred['project_size']['total_lines']} 行, {pred['project_size']['dep_count']} 依赖")
    if pred["step_predictions"]:
        print(f"\n  各步骤预计:")
        for s, d in sorted(pred["step_predictions"].items(), key=lambda x: -x[1]):
            pct = d / max(pred["predicted_total"], 1) * 100
            bar = "█" * max(1, int(pct / 5))
            print(f"    {s:<10} {d:>6.0f}s  {pct:>4.0f}%  {bar}")


def cmd_metrics_parallel(args: list) -> None:
    """CLI: cjc-run.py metrics parallel [project]"""
    pid = args[0] if args else None
    r = parallel_efficiency_report(pid)
    if r["analyzed_builds"] == 0:
        print_status("无并行构建数据 (需要 Step5/6/7 都执行过的构建)", "WARN")
        return
    print(f"\n  ⚡ 并行效率 (基于 {r['analyzed_builds']} 次构建)")
    print(f"  {'─' * 50}")
    print(f"  理论串行: {r['avg_serial']:.0f}s → 实际并行: {r['avg_parallel']:.0f}s")
    print(f"  加速比:   {r['avg_speedup']:.2f}x (理想 3.00x)  效率: {r['avg_efficiency']*100:.0f}%")
    print(f"  平均节省: {r['avg_time_saved']:.0f}s/构建")
    if r.get("latest"):
        l = r["latest"]
        bar = "█" * max(1, int(l["speedup"] / 3 * 20))
        print(f"\n  最近: {l['project']} v{l['version']}  {bar} {l['speedup']:.2f}x")
        print(f"    S5={l['Step5']:.1f}s S6={l['Step6']:.1f}s S7={l['Step7']:.1f}s")


def cmd_metrics(args: list) -> None:
    """CLI 入口: cjc-run.py metrics [report|anomalies|history|predict|parallel]"""
    subcmd = args[0] if args else "report"
    project_id = args[1] if len(args) > 1 else None
    if subcmd == "predict":
        cmd_metrics_prediction(args[1:] if len(args) > 1 else [])
    elif subcmd == "parallel":
        cmd_metrics_parallel(args[1:] if len(args) > 1 else [])
    elif subcmd == "anomalies" or subcmd == "check":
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
            icon = "✅" if r.get("status") == "success" else "❌"
            print(f"    {icon} {r['project']} v{r['version']} — {r['total_duration']}s ({r['timestamp'][:16]})")
    else:
        generate_report(project_id)
