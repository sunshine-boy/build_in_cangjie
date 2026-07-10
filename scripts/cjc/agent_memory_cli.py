"""cjc/agent_memory_cli.py — B3 Agent 记忆: CLI 入口 (拆分阶段3: 自 agent_memory.py 拆出)

机械拆分自 agent_memory.py L328-412 (cmd_agent_memory/_cmd_memory_stats/_cmd_memory_recall/_cmd_memory_list)。
下游 `from ..agent_memory import cmd_agent_memory` (agent_runner) 经壳 re-export 透传不变。
依赖 agent_memory_core 的 _detect_project_types/recall_memories/memory_stats/_load_memories。
"""
# arch-layer: L1
import sys

from .utils import print_status, format_step
from .agent_memory_core import (
    _detect_project_types, recall_memories, memory_stats, _load_memories,
)


def cmd_agent_memory(args: list) -> None:
    """CLI: cjc-run.py agent memory [stats|recall|list]

    用法:
      cjc-run.py agent memory stats     记忆统计
      cjc-run.py agent memory recall <project>  测试回忆 (模拟)
      cjc-run.py agent memory list      列出所有记忆
    """
    subcmd = args[0] if args else "stats"

    if subcmd == "stats":
        _cmd_memory_stats()
    elif subcmd == "recall":
        project_id = args[1] if len(args) > 1 else ""
        if not project_id:
            print("用法: cjc-run.py agent memory recall <project_id>")
            return
        _cmd_memory_recall(project_id)
    elif subcmd == "list":
        _cmd_memory_list()
    else:
        print(f"未知子命令: {subcmd}")
        print("  用法: cjc-run.py agent memory [stats|recall|list]")


def _cmd_memory_stats():
    """显示记忆统计"""
    stats = memory_stats()
    print(format_step("🧠 Agent 记忆统计"))
    if stats["total"] == 0:
        print_status("无记忆数据。构建成功后子Agent经验将自动记录。", "INFO")
        return

    print(f"  总记忆条目: {stats['total']}")
    print(f"  成功率:     {stats['success_rate']*100:.0f}%")
    print(f"  独立项目:   {stats['unique_projects']}")
    print()

    if stats.get("by_type"):
        print(f"  按类型分布:")
        for ptype, count in sorted(stats["by_type"].items(), key=lambda x: -x[1]):
            bar = "█" * min(count, 20)
            print(f"    {ptype:<12} {bar} {count}")


def _cmd_memory_recall(project_id: str) -> None:
    """测试回忆: 显示与目标项目相关的历史经验"""
    print(format_step(f"记忆回顾: {project_id}"))

    types = _detect_project_types(project_id)
    print(f"  项目类型: {', '.join(types) if types else 'general'}")

    memories = recall_memories(project_id, top_k=5)
    if not memories:
        print_status("未找到相关历史记忆", "INFO")
        return

    print(f"\n  找到 {len(memories)} 条相关记忆:\n")
    for i, m in enumerate(memories, 1):
        proj = f"{m.get('project_name', '?')} v{m.get('version', '?')}"
        status = "✅" if m.get("build_success") else "❌"
        types_str = ", ".join(m.get("project_types", []))
        errors = m.get("error_patterns", [])
        err_str = "; ".join(errors[:3]) if errors else "(无)"
        print(f"  [{i}] {status} {proj}")
        print(f"      类型: {types_str}")
        print(f"      时间: {m.get('timestamp', '?')[:16]}")
        if errors:
            print(f"      错误: {err_str[:120]}")


def _cmd_memory_list():
    """列出所有记忆"""
    memories = _load_memories(limit=50)
    if not memories:
        print_status("无记忆数据", "INFO")
        return

    print(format_step(f"记忆列表 ({len(memories)} 条)"))
    for m in memories:
        proj = f"{m.get('project_name', '?')} v{m.get('version', '?')}"
        status = "✅" if m.get("build_success") else "❌"
        ts = m.get("timestamp", "?")[:16]
        types = ", ".join(m.get("project_types", []))
        print(f"  {status} {proj:<30} [{types:<12}] {ts}")
