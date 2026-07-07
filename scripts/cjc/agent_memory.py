"""cjc/agent_memory.py — B3 Agent 记忆持久化 (拆分阶段3: 叶模块 re-export 売)

机械拆分后本文件仅保留 re-export, 下游引用不变:
  - scripts/cjc/agent_spawn.py `from .agent_memory import inject_memory_to_context`
  - scripts/cjc/agent_runner.py `from .agent_memory import record_experience, cmd_agent_memory`
真实定义迁移到:
  - agent_memory_core.py: record_experience/recall_memories/inject_memory_to_context/
                          memory_stats/_detect_project_types/_ensure_dir/_update_index/
                          _load_index/_load_memories
                          (+ _MEMORY_DIR/_MEMORY_FILE/_INDEX_FILE/_PROJECT_TYPE_PATTERNS 常量)
  - agent_memory_cli.py: cmd_agent_memory/_cmd_memory_stats/_cmd_memory_recall/_cmd_memory_list
"""
from .agent_memory_core import (
    _ensure_dir, _detect_project_types, record_experience, _update_index, _load_index,
    recall_memories, _load_memories, inject_memory_to_context, memory_stats,
    _MEMORY_DIR, _MEMORY_FILE, _INDEX_FILE, _PROJECT_TYPE_PATTERNS,
)
from .agent_memory_cli import (
    cmd_agent_memory, _cmd_memory_stats, _cmd_memory_recall, _cmd_memory_list,
)
