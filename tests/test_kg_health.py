"""tests/test_kg_health.py — 知识图谱健康度量单测

覆盖 kg_health.py:
  - record_lookup: 查询记录 + 条目统计更新
  - record_build_outcome: 构建结果记录
  - compute_metrics: 三类指标 (覆盖率/衰减率/准确率)
  - _load_lookups / _load_outcomes / _load_entry_stats: 数据加载

用 monkeypatch 替换 _HEALTH_DIR 到临时目录, 避免污染真实数据
"""
import os
import sys
import json
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


@pytest.fixture
def isolated_health_dir(monkeypatch, tmp_path):
    """隔离健康度量目录到临时路径"""
    import cjc.kg_health_core as kh
    monkeypatch.setattr(kh, "_HEALTH_DIR", str(tmp_path / "kg_health"))
    return str(tmp_path / "kg_health")


# ============================================================
#  record_lookup
# ============================================================

class TestRecordLookup:
    """record_lookup 查询记录"""

    def test_writes_lookup_entry(self, isolated_health_dir):
        from cjc.kg_health import record_lookup
        matches = [{"id": "C001", "confidence": "high"}, {"id": "C002", "confidence": "medium"}]
        record_lookup("unresolved reference", matches, project="test-proj")

        lookups_file = os.path.join(isolated_health_dir, "lookups.jsonl")
        assert os.path.exists(lookups_file)
        with open(lookups_file) as f:
            lines = f.readlines()
        assert len(lines) == 1
        entry = json.loads(lines[0])
        assert entry["matched"] is True
        assert entry["match_count"] == 2
        assert entry["match_ids"] == ["C001", "C002"]
        assert entry["high_conf_count"] == 1
        assert entry["medium_conf_count"] == 1
        assert entry["project"] == "test-proj"

    def test_records_unmatched(self, isolated_health_dir):
        from cjc.kg_health import record_lookup
        record_lookup("unknown error", [])
        lookups_file = os.path.join(isolated_health_dir, "lookups.jsonl")
        with open(lookups_file) as f:
            entry = json.loads(f.readline())
        assert entry["matched"] is False
        assert entry["match_count"] == 0

    def test_rag_count_tracked(self, isolated_health_dir):
        from cjc.kg_health import record_lookup
        matches = [
            {"id": "RAG-OHOS", "rag_source": "/path/to/doc"},
            {"id": "C001"},
        ]
        record_lookup("error", matches)
        with open(os.path.join(isolated_health_dir, "lookups.jsonl")) as f:
            entry = json.loads(f.readline())
        assert entry["rag_count"] == 1

    def test_error_preview_truncated(self, isolated_health_dir):
        """错误预览截断到 200 字符"""
        from cjc.kg_health import record_lookup
        long_error = "x" * 500
        record_lookup(long_error, [])
        with open(os.path.join(isolated_health_dir, "lookups.jsonl")) as f:
            entry = json.loads(f.readline())
        assert len(entry["error_preview"]) == 200


# ============================================================
#  record_build_outcome
# ============================================================

class TestRecordBuildOutcome:
    """record_build_outcome 构建结果记录"""

    def test_records_success(self, isolated_health_dir):
        from cjc.kg_health import record_build_outcome
        record_build_outcome("proj", "1.0", success=True,
                             match_ids=["C001"], engine_used=True)
        outcomes_file = os.path.join(isolated_health_dir, "outcomes.jsonl")
        assert os.path.exists(outcomes_file)
        with open(outcomes_file) as f:
            entry = json.loads(f.readline())
        assert entry["success"] is True
        assert entry["match_ids"] == ["C001"]

    def test_records_failure(self, isolated_health_dir):
        from cjc.kg_health import record_build_outcome
        record_build_outcome("proj", "1.0", success=False, engine_used=False)
        with open(os.path.join(isolated_health_dir, "outcomes.jsonl")) as f:
            entry = json.loads(f.readline())
        assert entry["success"] is False

    def test_updates_entry_hits(self, isolated_health_dir):
        """构建成功时更新条目 hit_count (需先 record_lookup 创建 entry_stats.json)"""
        from cjc.kg_health import record_lookup, record_build_outcome
        # 先 record_lookup 创建 entry_stats.json 并初始化 C001/C002
        record_lookup("error", [{"id": "C001"}, {"id": "C002"}])
        # 再 record_build_outcome 触发 hit_count 更新
        record_build_outcome("proj", "1.0", success=True,
                             match_ids=["C001", "C002"], engine_used=True)
        stats_file = os.path.join(isolated_health_dir, "entry_stats.json")
        assert os.path.exists(stats_file)
        with open(stats_file) as f:
            stats = json.load(f)
        assert stats["C001"]["hit_count"] == 1
        assert stats["C002"]["hit_count"] == 1


# ============================================================
#  compute_metrics
# ============================================================

class TestComputeMetrics:
    """compute_metrics 三类指标"""

    def test_empty_returns_zeros(self, isolated_health_dir):
        """无数据时返回零值"""
        from cjc.kg_health import compute_metrics
        m = compute_metrics()
        assert m["coverage"]["rate"] == 0
        assert m["coverage"]["total_lookups"] == 0
        assert m["decay"]["total_entries"] == 0
        assert m["accuracy"]["rate"] == 0

    def test_coverage_rate(self, isolated_health_dir):
        """覆盖率 = 命中查询 / 总查询"""
        from cjc.kg_health import record_lookup, compute_metrics
        # 3 次查询, 2 次命中
        record_lookup("error1", [{"id": "C001"}])
        record_lookup("error2", [{"id": "C002"}])
        record_lookup("error3", [])  # 未命中
        m = compute_metrics()
        assert m["coverage"]["total_lookups"] == 3
        assert m["coverage"]["matched_lookups"] == 2
        assert m["coverage"]["rate"] == pytest.approx(2/3, abs=0.01)

    def test_accuracy_rate(self, isolated_health_dir):
        """准确率 = 命中后构建成功 / 命中且用 engine 的总构建"""
        from cjc.kg_health import record_build_outcome, compute_metrics
        record_build_outcome("p", "1", success=True, match_ids=["C001"], engine_used=True)
        record_build_outcome("p", "1", success=False, match_ids=["C002"], engine_used=True)
        m = compute_metrics()
        assert m["accuracy"]["total_builds_with_matches"] == 2
        assert m["accuracy"]["successful_builds"] == 1
        assert m["accuracy"]["rate"] == 0.5

    def test_decay_stagnant_ratio(self, isolated_health_dir):
        """衰减率 = 低频/总条目"""
        from cjc.kg_health import record_lookup, compute_metrics
        # C001 查 3 次 (活跃), C002 查 1 次 (低频)
        for _ in range(3):
            record_lookup("e", [{"id": "C001"}])
        record_lookup("e", [{"id": "C002"}])
        m = compute_metrics()
        assert m["decay"]["total_entries"] == 2
        # 低频条目 (<=2 次) 含 C002
        assert m["decay"]["low_freq_entries"] >= 1

    def test_metrics_structure(self, isolated_health_dir):
        """度量结构完整"""
        from cjc.kg_health import compute_metrics
        m = compute_metrics()
        assert "coverage" in m
        assert "decay" in m
        assert "accuracy" in m
        for key in ("rate", "total_lookups", "matched_lookups"):
            assert key in m["coverage"]
        for key in ("total_entries", "active_entries", "stagnant_ratio"):
            assert key in m["decay"]
        for key in ("rate", "total_builds_with_matches", "successful_builds"):
            assert key in m["accuracy"]


# ============================================================
#  数据加载函数
# ============================================================

class TestLoadFunctions:
    """_load_lookups / _load_outcomes / _load_entry_stats"""

    def test_load_lookups_limit(self, isolated_health_dir):
        from cjc.kg_health import record_lookup, _load_lookups
        for i in range(5):
            record_lookup(f"e{i}", [{"id": "C001"}])
        # limit=3 只返回最近 3 条
        lookups = _load_lookups(limit=3)
        assert len(lookups) == 3

    def test_load_lookups_empty(self, isolated_health_dir):
        from cjc.kg_health import _load_lookups
        assert _load_lookups() == []

    def test_load_entry_stats_empty(self, isolated_health_dir):
        from cjc.kg_health import _load_entry_stats
        assert _load_entry_stats() == {}

    def test_load_outcomes_empty(self, isolated_health_dir):
        from cjc.kg_health import _load_outcomes
        assert _load_outcomes() == []
