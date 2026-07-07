"""cjc/kg_health.py — A3 知识图谱健康度量 (拆分阶段3: 叶模块 re-export 壳)

机械拆分后本文件仅保留 re-export, 下游引用不变:
  - scripts/cjc/engine_core.py `from .kg_health import record_lookup`
  - scripts/cjc/dashboard_data.py / kb_quality.py `from .kg_health import compute_metrics`
  - scripts/cjc/steps/step4_build.py / step10_finish.py `from ..kg_health import record_build_outcome`
  - cjc-run.py `from cjc.kg_health import cmd_kg_health`
真实定义迁移到:
  - kg_health_core.py: record_lookup/record_build_outcome/compute_metrics/
                        _ensure_dir/_update_entry_stats/_update_entry_hits/
                        _load_lookups/_load_outcomes/_load_entry_stats
                        (+ _HEALTH_DIR/_DEFAULT_WINDOW 常量)
  - kg_health_cli.py: cmd_kg_health/_show_metrics/_show_lookups/_show_outcomes/_bar
"""
from .kg_health_core import (
    _ensure_dir, record_lookup, _update_entry_stats, record_build_outcome,
    _update_entry_hits, compute_metrics, _load_lookups, _load_outcomes, _load_entry_stats,
    _HEALTH_DIR, _DEFAULT_WINDOW,
)
from .kg_health_cli import cmd_kg_health, _show_metrics, _show_lookups, _show_outcomes, _bar
