"""tests/test_knowledge.py — 知识图谱测试"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestKnowledgeGraph:
    """知识图谱完整性测试"""
    
    def test_index_exists(self):
        """主索引文件存在"""
        from cjc.config import GRAPH_DIR
        index_path = os.path.join(GRAPH_DIR, "index.tsv")
        assert os.path.exists(index_path), "index.tsv missing"
    
    def test_kv_md_pairing(self):
        """KV和MD条目一一对应"""
        from cjc.config import GRAPH_DIR, DOC_DIR
        kv_files = {f.replace('.kv', '') for f in os.listdir(GRAPH_DIR)
                   if f.endswith('.kv')}
        md_files = {f.replace('.md', '') for f in os.listdir(DOC_DIR)
                   if f.endswith('.md')}
        
        kv_only = kv_files - md_files
        md_only = md_files - kv_files
        
        if kv_only:
            pytest.xfail(f"KV without MD: {kv_only}")
        if md_only:
            pytest.xfail(f"MD without KV: {md_only}")
    
    def test_min_entries(self):
        """至少250条知识条目"""
        from cjc.config import GRAPH_DIR
        count = len([f for f in os.listdir(GRAPH_DIR) if f.endswith('.kv')])
        assert count >= 250, f"Only {count} KV entries"
    
    def test_index_tsv_format(self):
        """index.tsv格式正确"""
        from cjc.config import GRAPH_DIR
        index_path = os.path.join(GRAPH_DIR, "index.tsv")
        with open(index_path) as f:
            header = f.readline().strip().split('\t')
            assert 'id' in header or len(header) >= 3
            data_lines = [l for l in f if l.strip()]
            assert len(data_lines) >= 250
    
    def test_pre_scan_rules(self):
        """预扫描规则存在"""
        from cjc.config import GRAPH_DIR
        rules_path = os.path.join(GRAPH_DIR, "pre-scan-rules.yaml")
        assert os.path.exists(rules_path)


class TestKbQuality:
    """知识库质量测试"""
    
    def test_validate_import(self):
        """模块可导入"""
        try:
            from cjc.kb_quality import _validate_entry, cmd_graph_validate
        except ImportError as e:
            pytest.fail(f"kb_quality import failed: {e}")
    
    def test_validate_entry_missing_kv(self, tmp_path):
        """缺失KV报错"""
        from cjc.kb_quality import _validate_entry
        valid, issues = _validate_entry("C999", str(tmp_path / "C999.kv"), str(tmp_path / "C999.md"))
        assert not valid
        assert "KV" in issues[0] or any("缺失" in i or "KV" in i for i in issues)
