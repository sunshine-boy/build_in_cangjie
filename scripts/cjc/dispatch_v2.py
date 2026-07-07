"""cjc/dispatch_v2.py - Phase 3 增强版批量调度 (拆分阶段3: 叶模块 re-export 売)

机械拆分后本文件仅保留 re-export, 下游引用不变:
  - scripts/cjc/dispatch_executor.py `from .dispatch_v2 import _build_remote, _exec_remote_dispatch`
  - cjc-run.py `from cjc.dispatch_v2 import cmd_dispatch_v2`
  - tests/test_dispatch_v2.py `from cjc.dispatch_v2 import _build_remote, _exec_remote_dispatch`
    + patch("cjc.dispatch_v2.run_cmd", ...) (壳透传, 但 patch 改指 dispatch_v2_core 才生效)
真实定义迁移到:
  - dispatch_v2_core.py: _print_progress/_run_plan/_run_run/_run_status/_run_tasklist/
                        _DISPATCH_STRATEGIES/_validate_remote_host/_build_remote/_exec_remote_dispatch
  - dispatch_v2_cli.py: cmd_dispatch_v2
"""
from .dispatch_v2_core import (
    _print_progress, _run_plan, _run_run, _run_status, _run_tasklist,
    _DISPATCH_STRATEGIES, _validate_remote_host, _build_remote, _exec_remote_dispatch,
)
from .dispatch_v2_cli import cmd_dispatch_v2
