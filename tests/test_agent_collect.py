"""tests/test_agent_collect.py — cjc.agent_collect 主Agent汇总测试

覆盖 agent_collect.py 的核心路径:
  - collect_and_check: 汇总子Agent结果 (空任务/全通过/有打回/auto_rework)
  - _super_collect: 超聚合 (空任务)
"""
import os
import sys
import json

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.agent_collect import collect_and_check
import cjc.agent_collect


def _make_task(tmp_path, tasks):
    """在 _TASKS_DIR 下构造任务文件"""
    tasks_dir = tmp_path / ".tasks"
    tasks_dir.mkdir(exist_ok=True)
    for i, t in enumerate(tasks):
        (tasks_dir / f"task_{i}.json").write_text(json.dumps(t))
    return tasks_dir


def test_collect_and_check_empty(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr("cjc.agent_collect._TASKS_DIR", str(tmp_path / ".tasks"))
    monkeypatch.setattr("cjc.agent_collect_core._ensure_tasks_dir", lambda: None)
    monkeypatch.setattr("cjc.agent_collect_core._list_tasks", lambda: [])
    r = collect_and_check()
    assert r["status"] == "empty"
    out = capsys.readouterr().out
    assert "无子Agent任务可汇总" in out


def test_collect_and_check_all_pass(monkeypatch, tmp_path, capsys):
    tasks = [{
        "task_id": "t1", "project": "t/echo4cj", "version": "1.0.0",
        "status": "success",
        "build": {"success": True},
        "quality": {"gates": {"G0": "pass", "G1": "pass", "G2": "pass",
                              "G3": "pass", "G4": "pass", "G5": "pass"}},
    }]
    monkeypatch.setattr("cjc.agent_collect._TASKS_DIR", str(tmp_path / ".tasks"))
    monkeypatch.setattr("cjc.agent_collect_core._ensure_tasks_dir", lambda: None)
    monkeypatch.setattr("cjc.agent_collect_core._list_tasks", lambda: tasks)
    r = collect_and_check()
    assert r["status"] == "completed"
    assert r["total"] == 1
    assert r["passed"] == 1
    assert r["failed"] == 0
    assert r["rework_needed"] == 0


def test_collect_and_check_build_fail_rework(monkeypatch, tmp_path, capsys):
    tasks = [{
        "task_id": "t2", "project": "t/fail4cj", "version": "0.1.0",
        "status": "failed",
        "build": {"success": False},
        "quality": {"gates": {}},
    }]
    monkeypatch.setattr("cjc.agent_collect._TASKS_DIR", str(tmp_path / ".tasks"))
    monkeypatch.setattr("cjc.agent_collect_core._ensure_tasks_dir", lambda: None)
    monkeypatch.setattr("cjc.agent_collect_core._list_tasks", lambda: tasks)
    r = collect_and_check()
    assert r["rework_needed"] == 1
    assert r["rework_list"][0]["project"] == "t/fail4cj"
    assert "构建失败" in r["rework_list"][0]["reasons"]


def test_collect_and_check_gate_fail_rework(monkeypatch, tmp_path, capsys):
    tasks = [{
        "task_id": "t3", "project": "t/gfail", "version": "1.0",
        "status": "failed",
        "build": {"success": True},
        "quality": {"gates": {"G0": "pass", "G1": "fail", "G2": "pass",
                              "G3": "pending", "G4": "pass", "G5": "fail"}},
    }]
    monkeypatch.setattr("cjc.agent_collect._TASKS_DIR", str(tmp_path / ".tasks"))
    monkeypatch.setattr("cjc.agent_collect_core._ensure_tasks_dir", lambda: None)
    monkeypatch.setattr("cjc.agent_collect_core._list_tasks", lambda: tasks)
    r = collect_and_check()
    assert r["rework_needed"] == 1
    reasons = r["rework_list"][0]["reasons"]
    assert "G1未通过" in reasons
    assert "G5功能完备性不达标" in reasons
    assert "G3" not in reasons  # G3 pending 不阻塞


def test_collect_and_check_auto_rework_flag(monkeypatch, tmp_path, capsys):
    tasks = [{
        "task_id": "t4", "project": "t/x", "version": "v",
        "status": "failed", "build": {"success": False}, "quality": {"gates": {}},
    }]
    monkeypatch.setattr("cjc.agent_collect._TASKS_DIR", str(tmp_path / ".tasks"))
    monkeypatch.setattr("cjc.agent_collect_core._ensure_tasks_dir", lambda: None)
    monkeypatch.setattr("cjc.agent_collect_core._list_tasks", lambda: tasks)
    # auto_rework=False → 不显自动打回提示
    collect_and_check(auto_rework=False)
    out = capsys.readouterr().out
    assert "自动打回" not in out


def test_collect_and_check_filter_by_ids(monkeypatch, tmp_path, capsys):
    tasks = [
        {"task_id": "keep", "project": "t/a", "version": "1", "status": "success",
         "build": {"success": True}, "quality": {"gates": {}}},
        {"task_id": "skip", "project": "t/b", "version": "1", "status": "failed",
         "build": {"success": True}, "quality": {"gates": {}}},
    ]
    monkeypatch.setattr("cjc.agent_collect._TASKS_DIR", str(tmp_path / ".tasks"))
    monkeypatch.setattr("cjc.agent_collect_core._ensure_tasks_dir", lambda: None)
    monkeypatch.setattr("cjc.agent_collect_core._list_tasks", lambda: tasks)
    r = collect_and_check(task_ids=["keep"])
    assert r["total"] == 1
    assert r["passed"] == 1


def test_collect_and_check_summary_report_saved(monkeypatch, tmp_path, capsys):
    tasks = [{
        "task_id": "t5", "project": "t/p", "version": "v",
        "status": "success", "build": {"success": True}, "quality": {"gates": {}},
    }]
    tasks_dir = tmp_path / ".tasks"
    monkeypatch.setattr("cjc.agent_collect._TASKS_DIR", str(tasks_dir))
    monkeypatch.setattr("cjc.agent_collect_core._ensure_tasks_dir", lambda: tasks_dir.mkdir(exist_ok=True))
    monkeypatch.setattr("cjc.agent_collect_core._list_tasks", lambda: tasks)
    r = collect_and_check()
    assert os.path.exists(r["summary_path"])
    content = open(r["summary_path"]).read()
    assert "主Agent质量汇总报告" in content
    assert "t/p" in content


def test_collect_and_check_rework_cmd_format(monkeypatch, tmp_path, capsys):
    tasks = [{
        "task_id": "t6", "project": "t/rc", "version": "2.0",
        "status": "failed", "build": {"success": False}, "quality": {"gates": {}},
    }]
    monkeypatch.setattr("cjc.agent_collect._TASKS_DIR", str(tmp_path / ".tasks"))
    monkeypatch.setattr("cjc.agent_collect_core._ensure_tasks_dir", lambda: None)
    monkeypatch.setattr("cjc.agent_collect_core._list_tasks", lambda: tasks)
    r = collect_and_check()
    cmd = r["rework_list"][0]["rework_cmd"]
    assert "cjc-run.py" in cmd
    assert "verify-build" in cmd
    assert "t/rc" in cmd
    assert "2.0" in cmd
    assert "--rework=3" in cmd
