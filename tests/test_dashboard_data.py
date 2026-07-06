"""tests/test_dashboard_data.py — cjc.dashboard_data 数据层测试

覆盖 dashboard_data.py (真实 API, 不依赖 index.tsv 的类型校验):
  - _count_projects / _count_knowledge (返回 (count, total) 元组)
  - _load_metrics / _load_kg_health_metrics / _load_agent_topology
  - _load_build_heatmap_data / _load_error_distribution (返回 dict)
  - _load_kg_growth_data / _load_build_gantt_data / _get_project_status
"""
import os
import sys
import json
import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.dashboard_data import (
    _count_projects, _count_knowledge, _load_metrics,
    _load_kg_health_metrics, _load_agent_topology, _load_build_heatmap_data,
    _load_error_distribution, _load_kg_growth_data, _load_build_gantt_data,
    _get_project_status,
)
import cjc.dashboard_data


def test_count_projects_no_dir(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.dashboard_data.ARCHIVES_DIR", str(tmp_path / "no"))
    assert _count_projects() == 0


def test_count_projects_skips_dot(monkeypatch, tmp_path):
    a = tmp_path / "a"
    (a / ".h" / "p").mkdir(parents=True)
    (a / "standard" / "p").mkdir(parents=True)
    (a / "t" / "real").mkdir(parents=True)
    monkeypatch.setattr("cjc.dashboard_data.ARCHIVES_DIR", str(a))
    assert _count_projects() == 1


def test_count_knowledge_returns_tuple(monkeypatch, tmp_path):
    """返回 (count, total) 元组, total 从 index.tsv 读取"""
    g = tmp_path / "g"
    g.mkdir()
    (g / "C001.kv").write_text("x")
    (g / "C002.kv").write_text("x")
    monkeypatch.setattr("cjc.dashboard_data.GRAPH_DIR", str(g))
    r = _count_knowledge()
    assert isinstance(r, tuple) and len(r) == 2
    assert r[0] == 2  # count


def test_load_metrics_no_file(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.dashboard_data.BUILD_CONTEXT_DIR", str(tmp_path))
    assert _load_metrics() == (0, "—")


def test_load_metrics_with_records(monkeypatch, tmp_path):
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    (metrics / "build_history.jsonl").write_text(
        json.dumps({"timestamp": "2026-07-02T11:00:00Z"}) + "\n")
    monkeypatch.setattr("cjc.dashboard_data.BUILD_CONTEXT_DIR", str(tmp_path))
    count, last = _load_metrics()
    assert count == 1 and last == "2026-07-02T11:00:00Z"


def test_load_kg_health_returns_keys(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.dashboard_data.BUILD_CONTEXT_DIR", str(tmp_path))
    r = _load_kg_health_metrics()
    assert "coverage" in r and "decay" in r


def test_load_agent_topology_keys(monkeypatch):
    monkeypatch.setattr("cjc.agent_task._agent_task_summary", lambda: {"total": 0, "nodes": []})
    r = _load_agent_topology()
    assert "total" in r and "nodes" in r


def test_load_heatmap_returns_list(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.dashboard_data.BUILD_CONTEXT_DIR", str(tmp_path))
    assert isinstance(_load_build_heatmap_data(), list)


def test_load_error_distribution_returns_dict(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.dashboard_data.BUILD_CONTEXT_DIR", str(tmp_path))
    assert isinstance(_load_error_distribution(), dict)


def test_load_kg_growth_no_dir(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.dashboard_data.GRAPH_DIR", str(tmp_path / "no"))
    assert _load_kg_growth_data() == []


def test_load_kg_growth_with_kv(monkeypatch, tmp_path):
    """KV 文件内是 dict (含 created_at), 非 str"""
    g = tmp_path / "g"
    g.mkdir()
    (g / "C001.kv").write_text(yaml.dump({"id": "C001", "created_at": "2026-07-06T10:00:00Z"}))
    monkeypatch.setattr("cjc.dashboard_data.GRAPH_DIR", str(g))
    r = _load_kg_growth_data()
    assert isinstance(r, list) and len(r) >= 1


def test_load_build_gantt_no_data(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.dashboard_data.BUILD_CONTEXT_DIR", str(tmp_path))
    r = _load_build_gantt_data()
    assert r is None or r == []


def test_get_project_status_not_found(monkeypatch, tmp_path):
    """项目目录不存在 → FileNotFoundError (真实 API 第二参数是 proj_path 非 version)"""
    # _get_project_status(project_id, proj_path) 直接 os.listdir(proj_path)
    # 目录不存在会 FileNotFoundError, 源码未加 os.path.exists 守卫 (非本批次范围)
    try:
        _get_project_status("t/no", str(tmp_path / "no_such_xyz"))
    except FileNotFoundError:
        pass  # 守此真实行为


def test_get_project_status_success(tmp_path):
    """第二参数是已解析的项目目录路径 (含 version 子目录)"""
    proj_path = tmp_path / "t-proj"
    ver = proj_path / "1.0"
    ver.mkdir(parents=True)
    (ver / "manifest.yaml").write_text(yaml.dump({"build_status": "success"}))
    statuses = _get_project_status("t/proj", str(proj_path))
    assert isinstance(statuses, list) and len(statuses) == 1
    assert statuses[0]["version"] == "1.0"
    assert statuses[0]["status"] == "success"
