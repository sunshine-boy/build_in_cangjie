"""cjc/agent_runner.py — AI Agent 协作框架 (v2) (拆分阶段3: 叶模块 re-export 売)

机械拆分后本文件仅保留 re-export, 下游引用不变:
  - scripts/cjc/dispatch_executor.py `from .agent_runner import execute_and_report`
  - scripts/cjc/agent_collect.py `from .agent_runner import execute_and_report`
  - tests/test_agent.py `from cjc.agent_runner import cmd_agent`
  - cjc-run.py `from cjc.agent_runner import cmd_agent`
真实定义迁移到:
  - agent_runner_core.py: execute_and_report/_gen_dsl/_gen_magic_cli_prompt/
                          _gen_aceharness_workflow_step
                          (+ agent_task/topology/spawn/collect 路由 import 透传)
  - agent_runner_cli.py: cmd_agent
"""
from .agent_task import (
    _TASKS_DIR, _task_path, _ensure_tasks_dir, _list_tasks, _agent_task_summary,
    PARTITIONS, PARTITION_NAMES, _get_partition, _partition_tasks, _list_projects_by_partition,
)
from .agent_topology import _show_agent_topology
from .agent_spawn import generate_subagent_context, _format_context_as_prompt
from .agent_collect import collect_and_check, _super_collect
from .agent_runner_core import (
    execute_and_report, _gen_dsl, _gen_magic_cli_prompt, _gen_aceharness_workflow_step,
)
from .agent_runner_cli import cmd_agent
