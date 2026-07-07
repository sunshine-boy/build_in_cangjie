"""cjc/engine_core.py - 错误匹配引擎核心 (Phase 2) (拆分阶段3: 叶模块 re-export 売)

机械拆分后本文件仅保留 re-export, 下游引用不变:
  - scripts/cjc/auto_fix.py `from .engine_core import match_error_v2`
  - scripts/cjc/root_cause.py `from .engine_core import match_error_v2`
  - scripts/cjc/steps/step4_build.py `from ..engine_core import match_error_v2`
  - scripts/cjc/engine_v2.py `from .engine_core import match_error_v2`
  - tests/test_engine.py `from cjc.engine_core import _tokenize/_coarse_filter_v2/_fine_rank_v2/...
真实定义迁移到:
  - engine_core_stages.py: _tokenize/_extract_context/_coarse_filter_v2/_fine_rank_v2/
                           _generate_solutions_v2/_principle_filter_v2/_output_v2/
                           MatchStage 类族/DEFAULT_MATCH_STAGES/_rag_fallback
                           (+ STAGE_WEIGHTS/SEVERITY_WEIGHTS/BUILTIN_PATTERNS 常量)
  - engine_core_pipeline.py: match_error_v2
"""
from .kg_index import load_index as _load_index
from .engine_core_stages import (
    _tokenize, _extract_context, _coarse_filter_v2, _fine_rank_v2,
    _generate_solutions_v2, _principle_filter_v2, _output_v2,
    MatchStage, _CoarseFilterStage, _FineRankStage, _GenerateSolutionsStage,
    _PrincipleFilterStage, _OutputStage, DEFAULT_MATCH_STAGES, _rag_fallback,
    STAGE_WEIGHTS, SEVERITY_WEIGHTS, BUILTIN_PATTERNS,
)
from .engine_core_pipeline import match_error_v2
