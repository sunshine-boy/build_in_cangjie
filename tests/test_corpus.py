"""tests/test_corpus.py — Corpus RAG 模块测试"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestCorpusConstants:
    """Corpus 常量测试"""
    
    def test_std_modules_count(self):
        """STD_MODULES 包含29-30个模块 (对齐cangjie_runtime release/1.0)"""
        from cjc.corpus_rag import STD_MODULES
        assert 28 <= len(STD_MODULES) <= 31
    
    def test_std_modules_contains_core(self):
        """核心模块存在"""
        from cjc.corpus_rag import STD_MODULES
        for mod in ["collection", "io", "convert", "fs", "core", "sync", "time"]:
            assert mod in STD_MODULES
    
    def test_module_priority_ranges(self):
        """模块优先级在有效范围内"""
        from cjc.corpus_rag import STD_MODULE_PRIORITY
        for mod, pri in STD_MODULE_PRIORITY.items():
            assert 0 < pri <= 1.0
    
    def test_section_weights(self):
        """搜索权重大于0"""
        from cjc.corpus_rag import SECTION_WEIGHTS
        for section, weight in SECTION_WEIGHTS.items():
            assert weight > 0
    
    def test_corpus_url(self):
        """Corpus URL有效"""
        from cjc.corpus_rag import CORPUS_GIT_URL
        assert "CangjieCorpus" in CORPUS_GIT_URL
    
    def test_runtime_branch(self):
        """运行时版本正确"""
        from cjc.corpus_rag import RUNTIME_BRANCH, RUNTIME_REPO_URL
        assert RUNTIME_BRANCH == "release/1.0"
        assert "cangjie_runtime" in RUNTIME_REPO_URL
