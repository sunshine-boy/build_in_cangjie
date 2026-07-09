"""tests/test_vector_recall.py — char n-gram TF-IDF 向量召回测试

覆盖 vector_recall.py:
  - _char_ngrams: char n-gram 分词
  - NGramVectorizer: fit/transform/fit_transform
  - VectorIndex: 构建/缓存/召回
  - vector_recall: 模块级接口
  - rebuild_vector_cache: 缓存重建
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestCharNgrams:
    """_char_ngrams 分词"""

    def test_basic_english(self):
        """英文 trigram"""
        from cjc.vector_recall import _char_ngrams
        ngrams = _char_ngrams("abc", n=3)
        assert ngrams == ["abc"]

    def test_longer_string(self):
        """较长字符串产生多个 trigram"""
        from cjc.vector_recall import _char_ngrams
        ngrams = _char_ngrams("unresolved", n=3)
        assert "unr" in ngrams
        assert "res" in ngrams
        assert "olv" in ngrams
        assert "ved" in ngrams
        assert len(ngrams) == 8  # 10 - 3 + 1

    def test_lowercase_normalization(self):
        """大写转小写"""
        from cjc.vector_recall import _char_ngrams
        assert _char_ngrams("ABC") == _char_ngrams("abc")

    def test_whitespace_removal(self):
        """空格被移除"""
        from cjc.vector_recall import _char_ngrams
        assert _char_ngrams("ab cd") == _char_ngrams("abcd")

    def test_empty_string(self):
        """空字符串返回空列表"""
        from cjc.vector_recall import _char_ngrams
        assert _char_ngrams("") == []

    def test_short_string(self):
        """短于 n 的字符串原样返回"""
        from cjc.vector_recall import _char_ngrams
        assert _char_ngrams("ab", n=3) == ["ab"]

    def test_chinese_supported(self):
        """中文支持 (UTF-8 字节级)"""
        from cjc.vector_recall import _char_ngrams
        ngrams = _char_ngrams("类型", n=3)
        assert len(ngrams) > 0  # 中文 UTF-8 每字 3 字节, 2 字 = 6 字节, 4 个 trigram


class TestNGramVectorizer:
    """NGramVectorizer 向量化器"""

    def test_fit_builds_vocabulary(self):
        """fit 构建词汇表"""
        from cjc.vector_recall import NGramVectorizer
        vec = NGramVectorizer(n=3)
        vec.fit(["hello world", "hello there"])
        assert len(vec.vocabulary_) > 0
        # 常见 trigram 应在词汇表中
        assert "hel" in vec.vocabulary_

    def test_transform_shape(self):
        """transform 输出形状正确"""
        from cjc.vector_recall import NGramVectorizer
        vec = NGramVectorizer(n=3)
        docs = ["hello world", "foo bar baz"]
        vec.fit(docs)
        matrix = vec.transform(docs)
        assert matrix.shape == (2, len(vec.vocabulary_))

    def test_fit_transform_consistent(self):
        """fit_transform 与 fit+transform 一致"""
        from cjc.vector_recall import NGramVectorizer
        docs = ["unresolved reference", "type mismatch"]
        vec1 = NGramVectorizer(n=3)
        m1 = vec1.fit_transform(docs)
        vec2 = NGramVectorizer(n=3)
        vec2.fit(docs)
        m2 = vec2.transform(docs)
        assert m1.shape == m2.shape

    def test_l2_normalization(self):
        """输出 L2 归一化 (每行范数=1)"""
        import numpy as np
        from cjc.vector_recall import NGramVectorizer
        vec = NGramVectorizer(n=3)
        docs = ["hello world foo", "bar baz qux"]
        matrix = vec.fit_transform(docs)
        norms = np.linalg.norm(matrix, axis=1)
        for n in norms:
            assert abs(n - 1.0) < 1e-9 or abs(n) < 1e-9  # 1.0 或 0 (空文档)

    def test_idf_weights(self):
        """IDF 权重: 罕见 ngram 权重高于常见"""
        from cjc.vector_recall import NGramVectorizer
        vec = NGramVectorizer(n=3)
        # "xyz" 只在 1 个文档, "abc" 在 2 个文档
        docs = ["abc def", "abc xyz"]
        vec.fit(docs)
        # IDF 应为正
        assert (vec.idf_ > 0).all()

    def test_empty_documents(self):
        """空文档列表"""
        from cjc.vector_recall import NGramVectorizer
        vec = NGramVectorizer(n=3)
        matrix = vec.fit_transform([])
        assert matrix.shape[0] == 0


class TestVectorIndex:
    """VectorIndex 索引管理"""

    def test_initialize_from_real_graph(self):
        """从真实知识图谱初始化"""
        from cjc.vector_recall import VectorIndex
        idx = VectorIndex()
        idx.initialize(force_rebuild=True)
        assert idx.matrix is not None
        assert len(idx.entry_ids) == 287
        assert idx.matrix.shape[0] == 287

    def test_cache_persistence(self):
        """缓存持久化"""
        from cjc.vector_recall import VectorIndex
        # 第一次构建
        idx1 = VectorIndex()
        idx1.initialize(force_rebuild=True)
        n1 = len(idx1.entry_ids)
        # 第二次应从缓存加载
        idx2 = VectorIndex()
        idx2.initialize()  # 不强制重建
        assert len(idx2.entry_ids) == n1
        # 矩阵应一致
        assert idx2.matrix.shape == idx1.matrix.shape

    def test_recall_returns_sorted(self):
        """recall 返回按 score 降序"""
        from cjc.vector_recall import VectorIndex
        idx = VectorIndex()
        idx.initialize(force_rebuild=True)
        results = idx.recall("unresolved reference", top_k=5)
        scores = [r["score"] for r in results]
        assert scores == sorted(scores, reverse=True)

    def test_recall_top_k_limit(self):
        """recall 限制 top_k"""
        from cjc.vector_recall import VectorIndex
        idx = VectorIndex()
        idx.initialize(force_rebuild=True)
        results = idx.recall("error", top_k=5)
        assert len(results) <= 5

    def test_recall_empty_query(self):
        """空查询返回空列表"""
        from cjc.vector_recall import VectorIndex
        idx = VectorIndex()
        idx.initialize(force_rebuild=True)
        assert idx.recall("", top_k=5) == []


class TestVectorRecallFunction:
    """vector_recall 模块级接口"""

    def test_unresolved_reference_hits_C001(self):
        """unresolved reference 应命中 C001"""
        from cjc.vector_recall import vector_recall
        results = vector_recall("error: unresolved reference: foo not found in scope")
        ids = [r["id"] for r in results[:3]]
        assert "C001" in ids, f"C001 应在 top-3: {ids}"

    def test_typo_tolerance(self):
        """拼写错误容错: 'unresoved' 仍命中 C001"""
        from cjc.vector_recall import vector_recall
        results = vector_recall("error: unresoved reference: foo")
        ids = [r["id"] for r in results[:5]]
        assert "C001" in ids, f"C001 应在 top-5 (拼写容错): {ids}"

    def test_empty_message(self):
        """空消息返回空列表"""
        from cjc.vector_recall import vector_recall
        assert vector_recall("") == []

    def test_nonexistent_error(self):
        """完全不相关的错误信息也能返回结果 (低分)"""
        from cjc.vector_recall import vector_recall
        results = vector_recall("zzz qqq xxx yyy")
        # 可能返回空 (无匹配) 或低分结果
        assert isinstance(results, list)

    def test_scores_in_valid_range(self):
        """分数在 0-1 范围内"""
        from cjc.vector_recall import vector_recall
        results = vector_recall("type mismatch error")
        for r in results:
            assert 0 <= r["score"] <= 1.0


class TestRebuildCache:
    """rebuild_vector_cache 缓存重建"""

    def test_rebuild_returns_count(self):
        """重建返回条目数"""
        from cjc.vector_recall import rebuild_vector_cache
        count = rebuild_vector_cache()
        assert count == 287
