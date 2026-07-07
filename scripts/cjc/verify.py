"""cjc/verify.py — G0-G5 质量门禁验证 (拆分阶段3: 叶模块 re-export 壳)

机械拆分后本文件仅保留 re-export, 下游引用不变:
  - scripts/cjc/dispatch_executor.py `from .verify import run_verify`
  - scripts/cjc/agent_collect.py `from .verify import run_verify, _should_rework, _get_failed_gates`
  - scripts/cjc/agent_runner_core.py `from .verify import run_verify` (延迟 import)
  - tests/test_verify.py `from cjc.verify import _scan_src_modules/_should_rework/_get_failed_gates`
  - tests/test_dispatch_executor.py `monkeypatch.setattr("cjc.verify.run_verify", ...)`
  - cjc-run.py `from cjc.verify import cmd_verify_build`
真实定义迁移到:
  - verify_core.py: _scan_src_modules/_run_g5_check/_print_g5_detail/_inject_rework_notes/
                   run_verify/_should_rework/_get_failed_gates
  - verify_cli.py: cmd_verify_build
"""
from .verify_core import (
    _scan_src_modules, _run_g5_check, _print_g5_detail, _inject_rework_notes,
    run_verify, _should_rework, _get_failed_gates,
)
from .verify_cli import cmd_verify_build
