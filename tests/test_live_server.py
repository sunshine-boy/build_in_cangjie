"""tests/test_live_server.py — cjc.live_server 实时服务器测试

覆盖 live_server.py 的核心路径:
  - _collect_snapshot: 工程状态快照 (空archives/项目统计/构建历史/测试统计)
注: LiveHandler/start_server 涉及 socket/thread, 不在单元测试范围 (集成测试覆盖)
"""
import os
import sys
import json

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.live_server import _collect_snapshot
import cjc.live_server


def test_collect_snapshot_empty(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(tmp_path / "a"))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.config.BUILD_CONTEXT_DIR", str(tmp_path / "ctx"))
    monkeypatch.setattr("cjc.live_server.ARCHIVES_DIR", str(tmp_path / "a"))
    monkeypatch.setattr("cjc.live_server.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.live_server.BUILD_CONTEXT_DIR", str(tmp_path / "ctx"))
    snap = _collect_snapshot()
    assert snap["projects"] == 0
    assert snap["builds_total"] == 0
    assert snap["live"] is True


def test_collect_snapshot_counts_projects(monkeypatch, tmp_path):
    archives = tmp_path / "a"
    (archives / "t" / "echo4cj" / "1.0.0").mkdir(parents=True)
    (archives / "t" / "echo4cj" / "1.0.0" / "manifest.yaml").write_text("name: x\n")
    (archives / "t" / "json4cj" / "0.1.0").mkdir(parents=True)
    (archives / "t" / "json4cj" / "0.1.0" / "manifest.yaml").write_text("name: y\n")
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(archives))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.config.BUILD_CONTEXT_DIR", str(tmp_path / "ctx"))
    monkeypatch.setattr("cjc.live_server.ARCHIVES_DIR", str(archives))
    monkeypatch.setattr("cjc.live_server.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.live_server.BUILD_CONTEXT_DIR", str(tmp_path / "ctx"))
    snap = _collect_snapshot()
    assert snap["projects"] == 2


def test_collect_snapshot_skips_dot_and_standard(monkeypatch, tmp_path):
    archives = tmp_path / "a"
    (archives / ".hidden" / "p" / "v").mkdir(parents=True)
    (archives / ".hidden" / "p" / "v" / "manifest.yaml").write_text("x\n")
    (archives / "standard" / "p" / "v").mkdir(parents=True)
    (archives / "standard" / "p" / "v" / "manifest.yaml").write_text("x\n")
    (archives / "t" / "real" / "v").mkdir(parents=True)
    (archives / "t" / "real" / "v" / "manifest.yaml").write_text("x\n")
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(archives))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.config.BUILD_CONTEXT_DIR", str(tmp_path / "ctx"))
    monkeypatch.setattr("cjc.live_server.ARCHIVES_DIR", str(archives))
    monkeypatch.setattr("cjc.live_server.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.live_server.BUILD_CONTEXT_DIR", str(tmp_path / "ctx"))
    snap = _collect_snapshot()
    assert snap["projects"] == 1  # 只有 t/real


def test_collect_snapshot_kv_count(monkeypatch, tmp_path):
    graph = tmp_path / "g"
    graph.mkdir()
    (graph / "C001.kv").write_text("x")
    (graph / "C002.kv").write_text("x")
    (graph / "readme.md").write_text("x")  # 非 .kv
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(tmp_path / "a"))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(graph))
    monkeypatch.setattr("cjc.config.BUILD_CONTEXT_DIR", str(tmp_path / "ctx"))
    monkeypatch.setattr("cjc.live_server.ARCHIVES_DIR", str(tmp_path / "a"))
    monkeypatch.setattr("cjc.live_server.GRAPH_DIR", str(graph))
    monkeypatch.setattr("cjc.live_server.BUILD_CONTEXT_DIR", str(tmp_path / "ctx"))
    snap = _collect_snapshot()
    assert snap["knowledge_entries"] == 2


def test_collect_snapshot_build_history(monkeypatch, tmp_path):
    ctx_dir = tmp_path / "ctx"
    metrics = ctx_dir / "metrics"
    metrics.mkdir(parents=True)
    history = metrics / "build_history.jsonl"
    history.write_text(
        json.dumps({"build_status": "success", "project_id": "t/p1", "version": "1.0", "duration_seconds": 10}) + "\n"
        + json.dumps({"build_status": "failed", "project_id": "t/p2", "version": "0.1", "duration_seconds": 5}) + "\n"
    )
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(tmp_path / "a"))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.config.BUILD_CONTEXT_DIR", str(ctx_dir))
    monkeypatch.setattr("cjc.live_server.ARCHIVES_DIR", str(tmp_path / "a"))
    monkeypatch.setattr("cjc.live_server.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.live_server.BUILD_CONTEXT_DIR", str(ctx_dir))
    snap = _collect_snapshot()
    assert snap["builds_total"] == 2
    assert snap["builds_success"] == 1
    assert len(snap["recent_builds"]) == 2


def test_collect_snapshot_success_rate(monkeypatch, tmp_path):
    ctx_dir = tmp_path / "ctx"
    metrics = ctx_dir / "metrics"
    metrics.mkdir(parents=True)
    (metrics / "build_history.jsonl").write_text(
        json.dumps({"build_status": "success"}) + "\n"
        + json.dumps({"build_status": "success"}) + "\n"
        + json.dumps({"build_status": "failed"}) + "\n"
    )
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(tmp_path / "a"))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.config.BUILD_CONTEXT_DIR", str(ctx_dir))
    monkeypatch.setattr("cjc.live_server.ARCHIVES_DIR", str(tmp_path / "a"))
    monkeypatch.setattr("cjc.live_server.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.live_server.BUILD_CONTEXT_DIR", str(ctx_dir))
    snap = _collect_snapshot()
    assert snap["success_rate"] == 66.7  # 2/3 * 100, round 1


def test_collect_snapshot_tests_from_builds(monkeypatch, tmp_path):
    ctx_dir = tmp_path / "ctx"
    metrics = ctx_dir / "metrics"
    metrics.mkdir(parents=True)
    (metrics / "build_history.jsonl").write_text(
        json.dumps({"build_status": "success", "tests": {"passed": 100, "failed": 5}}) + "\n"
    )
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(tmp_path / "a"))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.config.BUILD_CONTEXT_DIR", str(ctx_dir))
    monkeypatch.setattr("cjc.live_server.ARCHIVES_DIR", str(tmp_path / "a"))
    monkeypatch.setattr("cjc.live_server.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.live_server.BUILD_CONTEXT_DIR", str(ctx_dir))
    snap = _collect_snapshot()
    assert snap["tests"]["passed"] == 100
    assert snap["tests"]["failed"] == 5
    assert snap["tests"]["total"] == 105
