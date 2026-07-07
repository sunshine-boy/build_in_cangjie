"""tests/test_engine_v2_core.py — engine_v2 核心匹配引擎单测

覆盖纯逻辑函数 (无文件依赖, 直接传入 index_entries):
  - _tokenize: 词元分解
  - _extract_context: 上下文提取 (编译阶段/文件路径/行号/错误码)
  - _coarse_filter_v2: 五维评分粗筛 + 向量召回候选放宽
  - _fine_rank_v2: 精排 (regex/root_cause 加成)
  - _rag_fallback: score 相对归一化 (P2 修复回归保护)
  - match_error_v2: 端到端匹配流程

注: 不测 CLI/交互函数 (cmd_engine_v2/_interactive_engine)
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestTokenize:
    """_tokenize 词元分解"""

    def test_basic_tokenization(self):
        from cjc.engine_core import _tokenize
        tokens = _tokenize("unresolved reference foo")
        assert "unresolved" in tokens
        assert "reference" in tokens
        assert "foo" in tokens

    def test_lowercase_normalization(self):
        from cjc.engine_core import _tokenize
        assert _tokenize("Unresolved REFERENCE") == _tokenize("unresolved reference")

    def test_stopwords_removed(self):
        from cjc.engine_core import _tokenize
        tokens = _tokenize("the error is in the file")
        assert "the" not in tokens
        assert "is" not in tokens
        assert "in" not in tokens
        assert "error" in tokens
        assert "file" in tokens

    def test_short_tokens_filtered(self):
        """长度 ≤1 的词元被过滤"""
        from cjc.engine_core import _tokenize
        tokens = _tokenize("a b c error")
        assert "a" not in tokens
        assert "b" not in tokens
        assert "error" in tokens

    def test_returns_counter(self):
        """返回 Counter (词频)"""
        from cjc.engine_core import _tokenize
        tokens = _tokenize("error error foo foo foo")
        assert tokens["error"] == 2
        assert tokens["foo"] == 3

    def test_empty_string(self):
        from cjc.engine_core import _tokenize
        assert len(_tokenize("")) == 0


class TestExtractContext:
    """_extract_context 上下文提取"""

    def test_default_stage_compile(self):
        from cjc.engine_core import _extract_context
        ctx = _extract_context("something went wrong")
        assert ctx["stage"] == "compile"
        assert ctx["score_boost"] == 0

    def test_link_stage_detected(self):
        from cjc.engine_core import _extract_context
        ctx = _extract_context("undefined symbol: linker error")
        assert ctx["stage"] == "link"

    def test_runtime_stage_detected(self):
        from cjc.engine_core import _extract_context
        ctx = _extract_context("NullPointerException at runtime")
        assert ctx["stage"] == "runtime"

    def test_file_path_extracted(self):
        from cjc.engine_core import _extract_context
        ctx = _extract_context("error in src/main.cj")
        assert "file" in ctx
        assert ctx["file"].endswith(".cj")
        assert ctx["score_boost"] >= 0.1

    def test_line_number_extracted(self):
        from cjc.engine_core import _extract_context
        ctx = _extract_context("error at line 42")
        assert ctx.get("line") == 42
        assert ctx["score_boost"] >= 0.05

    def test_score_boost_accumulates(self):
        """文件路径 + 行号 + 错误码累加 score_boost"""
        from cjc.engine_core import _extract_context
        ctx = _extract_context("error in src/main.cj at line 42 code C001")
        # 文件 0.1 + 行号 0.05 (+ 错误码 0.1 如果匹配)
        assert ctx["score_boost"] >= 0.15


class TestCoarseFilterV2:
    """_coarse_filter_v2 五维评分粗筛"""

    @pytest.fixture
    def sample_entries(self):
        return [
            {
                "id": "C001", "title": "Unresolved Reference",
                "match_keywords": "unresolved,reference",
                "category": "compile", "severity": "error",
            },
            {
                "id": "C002", "title": "Link Error",
                "match_keywords": "linker,undefined",
                "category": "link", "severity": "error",
            },
            {
                "id": "C003", "title": "Test Failure",
                "match_keywords": "test,assertion",
                "category": "runtime", "severity": "warning",
            },
            {
                "id": "C004", "title": "No Keywords",
                "match_keywords": "",
                "category": "compile", "severity": "warning",
            },
        ]

    def test_keyword_match_ranks_higher(self, sample_entries):
        """关键词匹配的条目应排在前面"""
        from cjc.engine_core import _coarse_filter_v2
        matches = _coarse_filter_v2("unresolved reference error", sample_entries)
        assert len(matches) > 0
        # C001 关键词全匹配, 应排第一
        assert matches[0]["id"] == "C001"

    def test_no_keyword_match_filtered(self, sample_entries):
        """无关键词匹配且非向量候选的条目被过滤"""
        from cjc.engine_core import _coarse_filter_v2
        matches = _coarse_filter_v2("completely unrelated message", sample_entries)
        ids = [m["id"] for m in matches]
        # C004 无关键词, 且非向量候选, 必被过滤
        assert "C004" not in ids

    def test_vector_candidate_kept_without_keyword(self, sample_entries):
        """向量召回候选即使无关键词匹配也保留"""
        from cjc.engine_core import _coarse_filter_v2
        # C004 无关键词, 但作为向量候选传入
        vector_recall = [{"id": "C004", "score": 0.5}]
        matches = _coarse_filter_v2("unrelated", sample_entries, vector_recall_ids=vector_recall)
        ids = [m["id"] for m in matches]
        assert "C004" in ids

    def test_vector_score_adds_bonus(self, sample_entries):
        """向量召回候选获得 vector_score 加成"""
        from cjc.engine_core import _coarse_filter_v2
        vector_recall = [{"id": "C001", "score": 0.8}]
        with_vec = _coarse_filter_v2("unresolved reference", sample_entries, vector_recall_ids=vector_recall)
        without_vec = _coarse_filter_v2("unresolved reference", sample_entries)
        c001_with = [m for m in with_vec if m["id"] == "C001"][0]
        c001_without = [m for m in without_vec if m["id"] == "C001"][0]
        assert c001_with["score"] > c001_without["score"]
        assert c001_with["vector_score"] == 0.8

    def test_stage_bonus_applied(self, sample_entries):
        """编译阶段匹配时 stage_bonus 生效"""
        from cjc.engine_core import _coarse_filter_v2
        # link 错误 + C002 link 条目 → stage_bonus = STAGE_WEIGHTS["link"] = 1.5
        matches = _coarse_filter_v2("undefined symbol linker error", sample_entries)
        c002 = [m for m in matches if m["id"] == "C002"][0]
        assert c002["stage_bonus"] == 1.5  # link 阶段权重

    def test_results_sorted_by_score(self, sample_entries):
        """结果按 score 降序"""
        from cjc.engine_core import _coarse_filter_v2
        matches = _coarse_filter_v2("unresolved reference link error", sample_entries)
        scores = [m["score"] for m in matches]
        assert scores == sorted(scores, reverse=True)

    def test_score_in_valid_range(self, sample_entries):
        """综合评分在合理范围 [0, 1]"""
        from cjc.engine_core import _coarse_filter_v2
        matches = _coarse_filter_v2("unresolved reference", sample_entries)
        for m in matches:
            assert 0 <= m["score"] <= 1, f"score {m['score']} 超出 [0,1]"

    def test_empty_entries(self):
        from cjc.engine_core import _coarse_filter_v2
        assert _coarse_filter_v2("error", []) == []

    def test_empty_error_msg(self, sample_entries):
        from cjc.engine_core import _coarse_filter_v2
        matches = _coarse_filter_v2("", sample_entries)
        # 空消息无关键词匹配, 非向量候选全过滤
        assert len(matches) == 0 or all(m.get("vector_score", 0) > 0 for m in matches)


class TestFineRankV2:
    """_fine_rank_v2 精排"""

    def test_no_kv_file_keeps_defaults(self):
        """无 KV 文件时填充默认空值"""
        from cjc.engine_core import _fine_rank_v2
        matches = [{"id": "C999", "score": 0.5, "entry": {}}]
        result = _fine_rank_v2(matches, "error")
        assert result[0]["root_cause"] == ""
        assert result[0]["solution"] == ""
        assert result[0]["regex_patterns"] == []

    def test_score_unchanged_without_kv(self):
        """无 KV 文件时 score 不变"""
        from cjc.engine_core import _fine_rank_v2
        matches = [{"id": "C999", "score": 0.5, "entry": {}}]
        result = _fine_rank_v2(matches, "error")
        assert result[0]["score"] == 0.5

    def test_results_resorted(self):
        """精排后重新按 score 降序"""
        from cjc.engine_core import _fine_rank_v2
        matches = [
            {"id": "C999", "score": 0.3, "entry": {}},
            {"id": "C998", "score": 0.5, "entry": {}},
        ]
        result = _fine_rank_v2(matches, "error")
        # 无 KV, score 不变, 但仍应排序
        scores = [m["score"] for m in result]
        assert scores == sorted(scores, reverse=True)


class TestRagFallbackNormalization:
    """_rag_fallback score 相对归一化 (P2 修复回归保护)"""

    def test_scores_in_zero_one(self):
        """所有 score 落在 [0,1] (P2 修复核心断言)"""
        from cjc.engine_core import _rag_fallback
        result = _rag_fallback("compile error")
        for r in result:
            score = r.get("score", 0)
            assert 0 <= score <= 1, f"RAG score {score} 超出 [0,1]: {r.get('id')}"

    def test_top_result_score_is_one(self):
        """最高分条目归一化后 score=1.0"""
        from cjc.engine_core import _rag_fallback
        result = _rag_fallback("compile error")
        if result:
            # 相对归一化: max_score/max_score = 1.0
            top_score = result[0]["score"]
            assert top_score == 1.0 or top_score == pytest.approx(1.0, abs=0.001)

    def test_empty_results_when_no_corpus(self, monkeypatch):
        """无 corpus 目录时返回空列表"""
        from cjc.engine_core import _rag_fallback
        import cjc.corpus_rag as crag
        monkeypatch.setattr(crag, "CORPUS_DIR", "/nonexistent/path/xyz")
        result = _rag_fallback("anything")
        assert result == []

    def test_results_have_required_fields(self):
        """结果包含必要字段"""
        from cjc.engine_core import _rag_fallback
        result = _rag_fallback("unresolved reference")
        for r in result:
            assert "id" in r
            assert "title" in r
            assert "score" in r
            assert "confidence" in r
            assert "rag_snippet" in r
            assert r["id"].startswith("RAG-")


class TestMatchErrorV2:
    """match_error_v2 端到端"""

    def test_returns_list(self):
        from cjc.engine_core import match_error_v2
        result = match_error_v2("some error")
        assert isinstance(result, list)

    def test_empty_error_returns_empty(self):
        from cjc.engine_core import match_error_v2
        result = match_error_v2("")
        assert result == []

    def test_result_entries_have_id(self):
        """匹配结果每项都有 id 字段"""
        from cjc.engine_core import match_error_v2
        result = match_error_v2("compile error")
        for r in result:
            assert "id" in r


class TestPrincipleFilterV2:
    """_principle_filter_v2 原则过滤 (P2-2 补测: 平台过滤分支未单测)"""

    def test_empty_matches_returns_empty(self):
        from cjc.engine_core import _principle_filter_v2
        assert _principle_filter_v2([]) == []

    def test_keeps_entry_without_principles(self):
        from cjc.engine_core import _principle_filter_v2
        m = {"id": "C001", "principles": []}
        result = _principle_filter_v2([m])
        assert len(result) == 1

    def test_filters_P999(self):
        """P999 禁止原则 → 排除"""
        from cjc.engine_core import _principle_filter_v2
        m = {"id": "C001", "principles": ["P001", "P999"]}
        result = _principle_filter_v2([m])
        assert len(result) == 0

    def test_platform_no_warning_when_in_list(self):
        """平台在 entry platforms 中 → 无 warning"""
        from cjc.engine_core import _principle_filter_v2
        m = {"id": "C001", "principles": [], "platforms": ["macos", "linux"]}
        result = _principle_filter_v2([m], platform="macos")
        assert result[0]["platform_warning"] is None

    def test_platform_warning_when_not_in_list(self):
        """平台不在 entry platforms 中 → 加 warning"""
        from cjc.engine_core import _principle_filter_v2
        m = {"id": "C001", "principles": [], "platforms": ["macos"]}
        result = _principle_filter_v2([m], platform="windows")
        assert "windows" in result[0]["platform_warning"]

    def test_platform_warning_none_when_no_platforms(self):
        """entry 无 platforms 字段 → 不加 warning (兼容旧条目)"""
        from cjc.engine_core import _principle_filter_v2
        m = {"id": "C001", "principles": [], "platforms": []}
        result = _principle_filter_v2([m], platform="macos")
        assert result[0]["platform_warning"] is None

    def test_no_platform_arg_no_warning(self):
        """未传 platform → 不检查平台, 全保留"""
        from cjc.engine_core import _principle_filter_v2
        m = {"id": "C001", "principles": [], "platforms": ["linux"]}
        result = _principle_filter_v2([m])
        assert result[0]["platform_warning"] is None
