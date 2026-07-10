"""cjc/auto_learn.py — A2 自动学习闭环 (拆分阶段3: 叶模块 re-export 壳)

机械拆分后本文件仅保留 re-export, 下游引用不变:
  - scripts/cjc/steps/step4_build.py `from ..auto_learn import record_miss`
  - scripts/cjc/steps/step10_finish.py `from ..auto_learn import finalize_draft, has_miss`
  - cjc-run.py `from cjc.auto_learn import cmd_auto_learn`
真实定义迁移到:
  - auto_learn_core.py: record_miss/has_miss/finalize_draft/_miss_dir/
                        _get_latest_patch/_extract_keywords/_summarize_error/
                        _next_draft_id/_build_draft_md/_cleanup_miss
                        (+ _AUTO_LEARN_DIR/_CJC_KEYWORDS 常量)
  - auto_learn_cli.py: cmd_auto_learn/_print_pending_misses/_print_auto_drafts
"""
from .auto_learn_core import (
    _miss_dir, record_miss, has_miss, finalize_draft,
    _get_latest_patch, _extract_keywords, _summarize_error,
    _next_draft_id, _build_draft_md, _cleanup_miss,
    _AUTO_LEARN_DIR, _CJC_KEYWORDS,
    # 多步骤自动学习 (P2 增强)
    record_step_error, has_step_miss, get_step_errors_stats,
    _step_miss_dir, _STEPS_AUTO_LEARN_DIR,
)
from .auto_learn_cli import cmd_auto_learn, _print_pending_misses, _print_auto_drafts
