"""
cjc/dispatch.py - 多任务调度 (Phase 1 兼容包装)
================================================
已由 dispatch_v2.py (Phase 2) 替代核心实现。
本模块保留为兼容包装，将 cmd_dispatch 委托给 dispatch_v2。
"""

import sys
from .dispatch_v2 import cmd_dispatch_v2


def cmd_dispatch(args):
    """批量构建调度 (委托给 dispatch_v2)
    
    用法:
      cjc-run.py dispatch plan <proj1> [proj2...]   显示构建计划
      cjc-run.py dispatch status <proj1> [proj2...]  查看状态
    """
    cmd_dispatch_v2(args)
