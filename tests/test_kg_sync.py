"""tests/test_kg_sync.py — 知识图谱同步测试 (P1-10)

覆盖:
  - _count_entries: 条目统计
  - cmd_kg_sync: CLI 入口
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestCountEntries:
    """_count_entries 条目统计"""

    def test_empty_dirs(self, tmp_path):
        """空目录返回全零"""
        from cjc import kg_sync as ks
        orig_graph = ks.GRAPH_DIR
        orig_doc = ks.DOC_DIR
        try:
            ks.GRAPH_DIR = str(tmp_path / "graph")
            ks.DOC_DIR = str(tmp_path / "doc")
            os.makedirs(ks.GRAPH_DIR, exist_ok=True)
            os.makedirs(ks.DOC_DIR, exist_ok=True)
            stats = ks._count_entries()
            assert stats["total_kv"] == 0
            assert stats["total_md"] == 0
            assert stats["paired"] == 0
        finally:
            ks.GRAPH_DIR = orig_graph
            ks.DOC_DIR = orig_doc

    def test_with_entries(self, tmp_path):
        """有条目时统计正确"""
        from cjc import kg_sync as ks
        orig_graph = ks.GRAPH_DIR
        orig_doc = ks.DOC_DIR
        try:
            ks.GRAPH_DIR = str(tmp_path / "graph")
            ks.DOC_DIR = str(tmp_path / "doc")
            os.makedirs(ks.GRAPH_DIR, exist_ok=True)
            os.makedirs(ks.DOC_DIR, exist_ok=True)

            # 创建 3 对 KV+MD + 1 个孤儿 KV
            for i in range(3):
                (tmp_path / "graph" / f"C00{i}.kv").write_text("key: value")
                (tmp_path / "doc" / f"C00{i}.md").write_text("# doc")
            (tmp_path / "graph" / "C099.kv").write_text("key: value")  # 孤儿 KV

            stats = ks._count_entries()
            assert stats["total_kv"] == 4
            assert stats["total_md"] == 3
            assert stats["paired"] == 3
            assert stats["orphan_kv"] == 1
            assert stats["orphan_md"] == 0
        finally:
            ks.GRAPH_DIR = orig_graph
            ks.DOC_DIR = orig_doc

    def test_orphan_md(self, tmp_path):
        """孤儿 MD 也被正确统计"""
        from cjc import kg_sync as ks
        orig_graph = ks.GRAPH_DIR
        orig_doc = ks.DOC_DIR
        try:
            ks.GRAPH_DIR = str(tmp_path / "graph")
            ks.DOC_DIR = str(tmp_path / "doc")
            os.makedirs(ks.GRAPH_DIR, exist_ok=True)
            os.makedirs(ks.DOC_DIR, exist_ok=True)

            (tmp_path / "doc" / "C999.md").write_text("# orphan")
            stats = ks._count_entries()
            assert stats["orphan_md"] == 1
        finally:
            ks.GRAPH_DIR = orig_graph
            ks.DOC_DIR = orig_doc


class TestCmdKgSync:
    """cmd_kg_sync CLI 入口"""

    def test_no_args_shows_usage(self, capsys):
        from cjc.kg_sync import cmd_kg_sync
        cmd_kg_sync([])
        captured = capsys.readouterr()
        assert "用法" in captured.out or "status" in captured.out

    def test_stats(self, capsys):
        from cjc.kg_sync import cmd_kg_sync
        cmd_kg_sync(["stats"])
        captured = capsys.readouterr()
        assert "KV 条目" in captured.out or "知识图谱" in captured.out

    def test_status(self, capsys):
        from cjc.kg_sync import cmd_kg_sync
        cmd_kg_sync(["status"])
        captured = capsys.readouterr()
        assert captured.out is not None  # 不崩溃即可
