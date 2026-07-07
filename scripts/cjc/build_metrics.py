"""cjc/build_metrics.py — 构建耗时分析与趋势监测 (拆分阶段3: 叶模块 re-export 壳)

机械拆分后本文件仅保留 re-export, 下游引用不变:
  - scripts/cjc/driver.py `from .build_metrics import record_build`
  - cjc-run.py `from cjc.build_metrics import cmd_metrics`
真实定义迁移到:
  - build_metrics_core.py: record_build/generate_report/detect_anomalies/
                           estimate_project_size/predict_duration/check_duration_anomaly/
                           _read_manifest_src_dir/parallel_efficiency_report/
                           _metrics_path/_load_history
                           (+ _METRICS_DIR/_DEFAULT_WINDOW 常量)
  - build_metrics_cli.py: cmd_metrics/cmd_metrics_prediction/cmd_metrics_parallel
"""
from .build_metrics_core import (
    record_build, generate_report, detect_anomalies,
    estimate_project_size, predict_duration, check_duration_anomaly,
    _read_manifest_src_dir, parallel_efficiency_report,
    _metrics_path, _load_history,
    _METRICS_DIR, _DEFAULT_WINDOW,
)
from .build_metrics_cli import cmd_metrics, cmd_metrics_prediction, cmd_metrics_parallel
