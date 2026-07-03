"""
cjc/dispatch.py - 多任务调度 (已由 dispatch_v2.py 替代)

⚠ 本模块已标记为废弃 (deprecated)，所有功能已迁移至 dispatch_v2.py。
  保留为向后兼容别名。

迁移指南:
  from .dispatch import cmd_dispatch   → from .dispatch_v2 import cmd_dispatch_v2 as cmd_dispatch
"""

import warnings

warnings.warn(
    "dispatch.py is deprecated, use dispatch_v2.py instead",
    DeprecationWarning,
    stacklevel=2
)

from .dispatch_v2 import cmd_dispatch_v2 as cmd_dispatch

__all__ = ["cmd_dispatch"]
