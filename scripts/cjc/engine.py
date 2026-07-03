"""
cjc/engine.py - 五阶段错误匹配引擎 (已由 engine_v2.py 替代)

⚠ 本模块已标记为废弃 (deprecated)，所有功能已迁移至 engine_v2.py。
  保留为向后兼容别名。

迁移指南:
  from .engine import match_error   → from .engine_v2 import match_error_v2 as match_error
  from .engine import _load_index   → from .engine_v2 import _load_index
"""

import warnings

# 废弃警告
warnings.warn(
    "engine.py is deprecated, use engine_v2.py instead",
    DeprecationWarning,
    stacklevel=2
)

# 将所有公共 API 委托给 engine_v2
from .engine_v2 import (
    match_error_v2 as match_error,
    _load_index,
    _search_index,
    _score_entry,
    _rag_fallback,
    match_error_v2,
)

__all__ = ["match_error", "match_error_v2", "_load_index", "_search_index", "_score_entry"]
