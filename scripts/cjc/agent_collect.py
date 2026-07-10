"""cjc/agent_collect.py — 主Agent汇总检查 (编排入口, 拆分后复用)

拆出:
  - agent_collect_core.py: collect_and_check / _super_collect / _inject_falsification_notes
  - agent_spot_check.py:   spot_check_and_report
"""

from .agent_task import _TASKS_DIR, _ensure_tasks_dir, _list_tasks

from .agent_collect_core import (
    collect_and_check,
    _super_collect,
    _inject_falsification_notes,
)
from .agent_spot_check import (
    spot_check_and_report,
)