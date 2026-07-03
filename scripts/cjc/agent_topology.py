"""
cjc/agent_topology.py — B1 子Agent 拓扑视图
==============================================
从 agent_runner.py 拆分 (路线图 G1), 负责子Agent 拓扑树形视图。

依赖: agent_task (_agent_task_summary) + utils
"""

from .agent_task import _agent_task_summary
from .utils import print_status, format_step


def _show_agent_topology():
    """显示子Agent 拓扑树形视图 (主Agent → 子Agent)"""
    summary = _agent_task_summary()
    total = summary["total"]

    if total == 0:
        print_status("无子Agent任务, 拓扑为空", "INFO")
        print("  使用 cjc-run.py agent dispatch <proj1> [proj2...] 启动")
        return

    print(format_step(f"子Agent 拓扑视图 ({total} 个节点)"))

    # 显示汇总仪表盘
    by_status = summary["by_status"]
    n_ok = by_status.get("success", 0)
    n_fail = by_status.get("failed", 0)
    n_total = sum(by_status.values())
    pct = n_ok / max(n_total, 1) * 100

    print(f"\n  {'═' * 60}")
    print(f"  📊 汇总  通过: {n_ok}/{n_total} ({pct:.0f}%)  失败: {n_fail}")
    if summary["last_dispatch"]:
        print(f"           最近调度: {summary['last_dispatch'][:16] if summary['last_dispatch'] else 'N/A'}")
    print(f"  {'═' * 60}")

    # 门禁通过率
    gates_p = summary["gates_passed"]
    gates_t = summary["gates_total"]
    if gates_t:
        print()
        print(f"  🛡️  门禁通过率:")
        for gk in ["G0", "G1", "G2", "G3", "G4", "G5"]:
            p = gates_p.get(gk, 0)
            t = gates_t.get(gk, 1)
            bar = "█" * max(1, int(p / max(t, 1) * 20)) + "░" * (20 - max(1, int(p / max(t, 1) * 20)))
            print(f"     {gk:<4} {bar}  {p}/{t}")

    # 树形拓扑
    print()
    print(f"  🌳 Agent 拓扑树:")
    nodes = summary["nodes"]

    if nodes:
        # 按时间分组 (同一天调度的视为一个会话)
        sessions = {}
        for n in nodes:
            day = n.get("timestamp", "?")[:10]
            sessions.setdefault(day, []).append(n)

        for day_idx, (day, day_nodes) in enumerate(sorted(sessions.items(), reverse=True)[:3]):
            label = f"会话 {day}" if day_idx == 0 else f"会话 {day} (历史)"

            print(f"\n     📋 {label}")
            for ni, n in enumerate(day_nodes):
                proj = f"{n['project']} v{n['version']}"
                status = n["status"]
                build_ok = n.get("build_ok", False)
                g5 = n.get("gates", {}).get("G5", "?")
                rework = " 🔄" if n.get("rework_needed") else ""

                icon = {"success": "✅", "failed": "❌", "running": "🔄"}.get(status, "⬚")
                g5_icon = {"pass": "🟢", "fail": "🔴", "partial": "🟡", "pending": "⏳"}.get(g5, "⬚")

                branch = "  │  " if ni < len(day_nodes) - 1 else "     "
                connector = "  ├─ " if ni < len(day_nodes) - 1 else "  └─ "

                print(f"     {connector}┌─ {icon} {proj}")
                print(f"     {branch}├─ 状态: {status}{rework}")
                print(f"     {branch}├─ 构建: {'✅ 成功' if build_ok else '❌ 失败'}")
                print(f"     {branch}└─ G5: {g5_icon} {g5}")

    # 说明
    print()
    print(f"  {'─' * 60}")
    print(f"  💡 使用 cjc-run.py agent dispatch 启动新会话")
    print(f"  💡 使用 cjc-run.py agent collect 汇总当前会话")
