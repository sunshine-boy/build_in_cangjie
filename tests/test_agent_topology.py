"""tests/test_agent_topology.py — cjc.agent_topology 子Agent拓扑测试

覆盖 agent_topology.py 的核心路径:
  - _show_agent_topology: 拓扑树形视图 (空会话/有节点)
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.agent_topology import _show_agent_topology


def test_show_agent_topology_empty(monkeypatch, capsys):
    """无子Agent任务 → INFO 提示, 不报错"""
    monkeypatch.setattr("cjc.agent_topology._agent_task_summary",
                        lambda: {"total": 0, "by_status": {}, "gates_passed": {},
                                 "gates_total": {}, "last_dispatch": None, "nodes": []})
    _show_agent_topology()
    out = capsys.readouterr().out
    assert "无子Agent任务" in out


def test_show_agent_topology_with_nodes(monkeypatch, capsys):
    """有节点 → 显示拓扑树 + 汇总仪表盘"""
    monkeypatch.setattr("cjc.agent_topology._agent_task_summary", lambda: {
        "total": 2, "by_status": {"success": 1, "failed": 1},
        "gates_passed": {"G0": 1, "G5": 1}, "gates_total": {"G0": 2, "G5": 2},
        "last_dispatch": "2026-07-06T10:00:00Z",
        "nodes": [
            {"project": "t/echo4cj", "version": "1.0.0", "status": "success",
             "build_ok": True, "gates": {"G5": "pass"}, "timestamp": "2026-07-06T10:00:00Z"},
            {"project": "t/json4cj", "version": "0.1.0", "status": "failed",
             "build_ok": False, "gates": {"G5": "fail"}, "timestamp": "2026-07-06T10:00:00Z",
             "rework_needed": True},
        ],
    })
    _show_agent_topology()
    out = capsys.readouterr().out
    assert "拓扑" in out
    assert "echo4cj" in out
    assert "json4cj" in out
    assert "通过:" in out  # 汇总仪表盘


def test_show_agent_topology_gate_bars(monkeypatch, capsys):
    """门禁通过率条形图 (G0-G5)"""
    monkeypatch.setattr("cjc.agent_topology._agent_task_summary", lambda: {
        "total": 1, "by_status": {"success": 1},
        "gates_passed": {"G0": 1, "G1": 0, "G2": 1, "G3": 1, "G4": 1, "G5": 1},
        "gates_total": {"G0": 2, "G1": 1, "G2": 1, "G3": 1, "G4": 1, "G5": 1},
        "last_dispatch": None,
        "nodes": [{"project": "p", "version": "v", "status": "success",
                   "build_ok": True, "gates": {}, "timestamp": "2026-07-06T00:00:00Z"}],
    })
    _show_agent_topology()
    out = capsys.readouterr().out
    assert "G0" in out and "G5" in out
    assert "门禁通过率" in out


def test_show_agent_topology_no_gates(monkeypatch, capsys):
    """gates_total 为空时不显门禁条形图"""
    monkeypatch.setattr("cjc.agent_topology._agent_task_summary", lambda: {
        "total": 1, "by_status": {"success": 1},
        "gates_passed": {}, "gates_total": {},
        "last_dispatch": None,
        "nodes": [{"project": "p", "version": "v", "status": "success",
                   "build_ok": True, "gates": {}, "timestamp": "2026-07-06T00:00:00Z"}],
    })
    _show_agent_topology()
    out = capsys.readouterr().out
    assert "门禁通过率" not in out
