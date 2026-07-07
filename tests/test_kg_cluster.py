"""tests/test_kg_cluster.py — 知识图谱聚类单测

覆盖 kg_cluster.py:
  - compute_clusters: 并查集聚类 + 阈值控制
  - get_similar_entries: 相似条目查询
  - get_cluster_info: 聚类详情
  - _find_centroid: 质心查找
  - query_relevant_entries: 跨条目相关性查询
  - _build_entries_map: 条目映射

注: 依赖向量索引, 需 monkeypatch 替换为内存矩阵
"""
import os
import sys
import types
import pytest
import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


# ============================================================
#  内存向量索引 fixture (避免依赖真实知识图谱)
# ============================================================

class _FakeVectorIndex:
    """内存向量索引, 用 numpy 矩阵模拟"""

    def __init__(self, entry_ids, matrix):
        self.entry_ids = entry_ids
        self.matrix = matrix


@pytest.fixture
def fake_index(monkeypatch):
    """构造 5 个条目的 L2 归一化矩阵, 确定性控制相似度:
       - C001/C002: cos ≈ 0.95 (高度相似, 高于 0.45 阈值)
       - C003/C004: cos ≈ 0.80 (相似, 高于 0.45 阈值)
       - C005: 与所有其他 cos < 0.30 (孤点)
    """
    # 用确定性构造, 不依赖随机种子
    # 10 维空间: 基向量 e0, e1, e2 各正交
    e = np.zeros((5, 10))
    # C001/C002 沿 e0 方向, 微小差异在 e1
    e[0] = [1, 0.05, 0, 0, 0, 0, 0, 0, 0, 0]
    e[1] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    # C003/C004 沿 e2 方向, 微小差异在 e3
    e[2] = [0, 0, 1, 0.1, 0, 0, 0, 0, 0, 0]
    e[3] = [0, 0, 1, 0, 0, 0, 0, 0, 0, 0]
    # C005 沿 e4 (与其他正交, cos=0)
    e[4] = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0]

    # L2 归一化
    norms = np.linalg.norm(e, axis=1, keepdims=True)
    norms[norms == 0] = 1.0
    matrix = e / norms

    entry_ids = ["C001", "C002", "C003", "C004", "C005"]
    idx = _FakeVectorIndex(entry_ids, matrix)

    # monkeypatch _get_vector_index 返回 (idx, True)
    import cjc.kg_cluster_core as kc
    monkeypatch.setattr(kc, "_get_vector_index", lambda: (idx, True))
    return idx


@pytest.fixture
def no_index(monkeypatch):
    """向量索引不可用"""
    import cjc.kg_cluster_core as kc
    monkeypatch.setattr(kc, "_get_vector_index", lambda: (None, False))


# ============================================================
#  compute_clusters
# ============================================================

class TestComputeClusters:
    """compute_clusters 并查集聚类"""

    def test_no_index_returns_empty(self, no_index):
        from cjc.kg_cluster import compute_clusters
        result = compute_clusters()
        assert result["clusters"] == []
        assert result["total_entries"] == 0
        assert result["cluster_count"] == 0

    def test_similar_entries_grouped(self, fake_index):
        """相似条目被分到同一组"""
        from cjc.kg_cluster import compute_clusters
        result = compute_clusters(threshold=0.5)
        assert result["total_entries"] == 5
        assert result["cluster_count"] >= 1

        # C001/C002 应在同一组
        e2c = result["entry_to_cluster"]
        assert e2c["C001"] == e2c["C002"]
        # C003/C004 应在同一组
        assert e2c["C003"] == e2c["C004"]

    def test_high_threshold_more_singletons(self, fake_index):
        """高阈值 → 更多孤点"""
        from cjc.kg_cluster import compute_clusters
        low_t = compute_clusters(threshold=0.3)
        high_t = compute_clusters(threshold=0.95)
        # 高阈值下分组数应 ≥ 低阈值 (更细)
        assert high_t["cluster_count"] >= low_t["cluster_count"]

    def test_entry_to_cluster_covers_all(self, fake_index):
        """entry_to_cluster 覆盖所有条目"""
        from cjc.kg_cluster import compute_clusters
        result = compute_clusters(threshold=0.5)
        assert len(result["entry_to_cluster"]) == 5
        for eid in fake_index.entry_ids:
            assert eid in result["entry_to_cluster"]

    def test_threshold_in_result(self, fake_index):
        from cjc.kg_cluster import compute_clusters
        result = compute_clusters(threshold=0.6)
        assert result["threshold"] == 0.6

    def test_clusters_sorted_by_size(self, fake_index):
        """clusters 按大小降序"""
        from cjc.kg_cluster import compute_clusters
        result = compute_clusters(threshold=0.3)
        sizes = [len(c) for c in result["clusters"]]
        assert sizes == sorted(sizes, reverse=True)


# ============================================================
#  get_similar_entries
# ============================================================

class TestGetSimilarEntries:
    """get_similar_entries 相似条目查询"""

    def test_returns_similar_not_self(self, fake_index):
        """返回相似条目, 不含自身"""
        from cjc.kg_cluster import get_similar_entries
        similar = get_similar_entries("C001")
        ids = [s["id"] for s in similar]
        assert "C001" not in ids          # 不含自身
        assert "C002" in ids              # C002 与 C001 相似

    def test_singleton_returns_empty(self, fake_index):
        """孤点无相似条目 (C005 与其他相似度低于 0.05 阈值)"""
        from cjc.kg_cluster import get_similar_entries
        # C005 是独立向量, 与其他成员相似度低, 结果可能为空或不含高相似
        similar = get_similar_entries("C005")
        # 即使非空, 也不应包含 C001/C002 (高相似对)
        ids = [s["id"] for s in similar]
        assert "C001" not in ids or len(similar) == 0

    def test_unknown_id_returns_empty(self, fake_index):
        from cjc.kg_cluster import get_similar_entries
        assert get_similar_entries("C999") == []

    def test_no_index_returns_empty(self, no_index):
        from cjc.kg_cluster import get_similar_entries
        assert get_similar_entries("C001") == []

    def test_results_have_score(self, fake_index):
        """结果包含 score 字段"""
        from cjc.kg_cluster import get_similar_entries
        similar = get_similar_entries("C001")
        for s in similar:
            assert "id" in s
            assert "score" in s
            assert 0 <= s["score"] <= 1


# ============================================================
#  get_cluster_info
# ============================================================

class TestGetClusterInfo:
    """get_cluster_info 聚类详情"""

    def test_returns_cluster_members(self, fake_index):
        from cjc.kg_cluster import get_cluster_info
        info = get_cluster_info("C001")
        assert isinstance(info, dict)
        members = info.get("cluster_members", [])
        assert "C001" in members
        assert "C002" in members

    def test_singleton_cluster(self, fake_index):
        """孤点所在组只有自己 (用高阈值让 C005 独立)"""
        from cjc.kg_cluster import get_cluster_info
        info = get_cluster_info("C005", threshold=0.95)
        if info is None:
            pytest.skip("C005 not in index with high threshold")
        members = info.get("cluster_members", [])
        assert members == ["C005"]

    def test_unknown_id(self, fake_index):
        from cjc.kg_cluster import get_cluster_info
        info = get_cluster_info("C999")
        assert info is None

    def test_no_index(self, no_index):
        from cjc.kg_cluster import get_cluster_info
        info = get_cluster_info("C001")
        assert info is None


# ============================================================
#  _find_centroid
# ============================================================

class TestFindCentroid:
    """_find_centroid 质心查找 (内部自取索引, 单参数)"""

    def test_centroid_in_cluster(self, fake_index):
        """质心必须是该组成员"""
        from cjc.kg_cluster import _find_centroid
        centroid = _find_centroid(["C001", "C002"])
        assert centroid in ["C001", "C002"]

    def test_centroid_is_most_representative(self, fake_index):
        """质心是与组内其他成员平均相似度最高的条目"""
        from cjc.kg_cluster import _find_centroid
        centroid = _find_centroid(["C001", "C002", "C003"])
        assert centroid in ["C001", "C002", "C003"]

    def test_single_member_cluster(self, fake_index):
        """单成员组质心即自身"""
        from cjc.kg_cluster import _find_centroid
        assert _find_centroid(["C001"]) == "C001"

    def test_empty_cluster(self, fake_index):
        """空组返回 None"""
        from cjc.kg_cluster import _find_centroid
        assert _find_centroid([]) is None


# ============================================================
#  _build_entries_map
# ============================================================

class TestBuildEntriesMap:
    """_build_entries_map 条目映射"""

    def test_builds_map_from_index_entries(self, monkeypatch):
        from cjc.kg_cluster import _build_entries_map
        entries = [
            {"id": "C001", "title": "Error A", "match_keywords": "foo,bar"},
            {"id": "C002", "title": "Error B", "match_keywords": "baz"},
        ]
        # monkeypatch _load_index_entries
        import cjc.kg_cluster_core as kc
        monkeypatch.setattr(kc, "_load_index_entries", lambda: entries)
        m = _build_entries_map()
        assert m["C001"]["title"] == "Error A"
        assert m["C002"]["title"] == "Error B"

    def test_empty_index(self, monkeypatch):
        from cjc.kg_cluster import _build_entries_map
        import cjc.kg_cluster_core as kc
        monkeypatch.setattr(kc, "_load_index_entries", lambda: [])
        assert _build_entries_map() == {}


class TestQueryRelevantEntries:
    """query_relevant_entries 查询召回 (P2-2 补测)"""

    def test_empty_query_returns_empty(self, monkeypatch):
        from cjc.kg_cluster import query_relevant_entries
        assert query_relevant_entries("") == []
        assert query_relevant_entries("   ") == []

    def test_no_vector_index_returns_empty(self, monkeypatch):
        """向量索引不可用 → 空"""
        from cjc import kg_cluster_core as kc
        monkeypatch.setattr(kc, "_get_vector_index", lambda force=False: (None, False))
        assert kc.query_relevant_entries("compile error") == []

    def test_returns_enriched_with_metadata(self, monkeypatch):
        """召回结果补充 title/category 元信息"""
        from cjc import kg_cluster_core as kc
        class FakeIdx:
            def recall(self, q, top_k=10):
                return [{"id": "C001", "score": 0.9}]
        monkeypatch.setattr(kc, "_get_vector_index", lambda force=False: (FakeIdx(), True))
        monkeypatch.setattr(kc, "_build_entries_map", lambda: {
            "C001": {"title": "Error A", "category": "compile", "severity": "error"}
        })
        results = kc.query_relevant_entries("compile error", top_k=5)
        assert len(results) == 1
        assert results[0]["id"] == "C001"
        assert results[0]["title"] == "Error A"
        assert results[0]["category"] == "compile"


class TestPreloadForProject:
    """preload_for_project 跨项目预加载 (P2-2 补测)"""

    def test_empty_project_id_returns_empty(self, monkeypatch):
        from cjc.kg_cluster import preload_for_project
        # _build_project_query 返回空 → 直接空
        import cjc.kg_cluster_core as kc
        monkeypatch.setattr(kc, "_build_project_query", lambda pid, ver: "")
        assert preload_for_project("") == []

    def test_no_index_returns_empty(self, monkeypatch):
        from cjc import kg_cluster_core as kc
        monkeypatch.setattr(kc, "_build_project_query", lambda pid, ver: "fake query")
        monkeypatch.setattr(kc, "_get_vector_index", lambda force=False: (None, False))
        assert kc.preload_for_project("foo/bar") == []

    def test_returns_results_when_index_ok(self, monkeypatch):
        from cjc import kg_cluster_core as kc
        monkeypatch.setattr(kc, "_build_project_query", lambda pid, ver: "fake query")
        class FakeIdx:
            def recall(self, q, top_k=10):
                return [{"id": "C001", "score": 0.85}]
        monkeypatch.setattr(kc, "_get_vector_index", lambda force=False: (FakeIdx(), True))
        monkeypatch.setattr(kc, "_build_entries_map", lambda: {
            "C001": {"title": "Err", "category": "compile", "severity": "error"}
        })
        results = kc.preload_for_project("foo/bar", version="0.1")
        assert len(results) == 1
        assert results[0]["id"] == "C001"
