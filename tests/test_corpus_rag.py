"""tests/test_corpus_rag.py — CangjieCorpus RAG 模块 (路线图 G0)

覆盖 corpus_rag.py 的纯函数:
  - _extract_search_terms: 错误消息→搜索关键词
  - _extract_snippet: 文档→关键词片段
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.corpus_rag import (
    _extract_search_terms,
    _extract_snippet,
    search_corpus,
    cmd_corpus,
)


class TestExtractSearchTerms:
    """_extract_search_terms 关键词提取"""

    def test_empty(self):
        terms = _extract_search_terms("")
        assert isinstance(terms, list)

    def test_unresolved_reference(self):
        terms = _extract_search_terms("error: unresolved reference to std.Collection")
        assert "unresolved" in terms or "std" in terms

    def test_compile_error_code(self):
        terms = _extract_search_terms("C001: unresolved reference")
        assert any("001" in t for t in terms) or any("unresolved" in t for t in terms)

    def test_link_error(self):
        terms = _extract_search_terms("link error: undefined symbol")
        assert "link error" in terms or "undefined" in terms

    def test_returns_at_most_5(self):
        terms = _extract_search_terms("error " * 50)
        assert len(terms) <= 5

    def test_removes_stopwords(self):
        terms = _extract_search_terms("the and for this that error not")
        assert "the" not in terms

    def test_cj_file_reference(self):
        terms = _extract_search_terms("src/parser.cj: error")
        assert "parser" in terms

    def test_type_mismatch(self):
        terms = _extract_search_terms("type mismatch: expected String but found Int")
        assert "mismatch" in terms or "String" in terms or "Int" in terms


class TestExtractSnippet:
    """_extract_snippet 文档片段提取"""

    def test_matching_line(self):
        lines = ["line1", "error found", "line3", "line4", "line5"]
        snippet = _extract_snippet("error found", "error", lines)
        assert "error found" in snippet
        assert "line1" in snippet  # context before
        assert "line4" in snippet  # context after (i+3 = lines[0:4])

    def test_no_match_returns_start(self):
        lines = ["a", "b", "c", "d", "e"]
        snippet = _extract_snippet("not found", "zzz", lines)
        assert "a" in snippet
        assert "e" in snippet

    def test_truncates_long_snippet(self):
        long_line = "x" * 100
        lines = ["start", long_line, "error here", long_line, "end"]
        snippet = _extract_snippet("error here", "error", lines)
        assert len(snippet) <= 503  # 500 + "..."

    def test_empty_lines(self):
        snippet = _extract_snippet("query", "query", [])
        assert isinstance(snippet, str)


class TestSearchCorpus:
    """search_corpus 搜索"""

    def test_no_corpus(self):
        results = search_corpus("test query")
        assert isinstance(results, list)


class TestCmdCorpus:
    """cmd_corpus CLI"""

    def test_no_args(self):
        import sys
        try:
            cmd_corpus([])
        except SystemExit:
            pass

    def test_status(self):
        try:
            cmd_corpus(["status"])
        except SystemExit:
            pass

    def test_search_query(self, capsys):
        cmd_corpus(["search", "test"])
        captured = capsys.readouterr()
        assert "未找到" in captured.out or "匹配" in captured.out
