"""tests/test_port_skeleton.py — TPC 移植脚手架测试

覆盖: _generate_port_tracker (P3-17 新函数)
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestGeneratePortTracker:
    """_generate_port_tracker 进度追踪清单生成"""

    def test_creates_tracker_file(self, tmp_path):
        from cjc.port_skeleton import _generate_port_tracker
        g5_entries = [
            {"class": "JsonParser", "java_file": "JsonParser.java",
             "cj_module": "json::JsonParser", "cj_file": "json/JsonParser.cj",
             "status": "scaffold"},
            {"class": "JsonWriter", "java_file": "JsonWriter.java",
             "cj_module": "json::JsonWriter", "cj_file": "json/JsonWriter.cj",
             "status": "done"},
        ]
        tracker_path = str(tmp_path / "PORT_TRACKER.md")
        _generate_port_tracker(tracker_path, "test-project", g5_entries)
        assert os.path.exists(tracker_path)
        content = open(tracker_path).read()
        assert "test-project" in content
        assert "JsonParser" in content
        assert "JsonWriter" in content
        assert "⬜" in content  # scaffold
        assert "✅" in content  # done

    def test_empty_g5_entries(self, tmp_path):
        from cjc.port_skeleton import _generate_port_tracker
        tracker_path = str(tmp_path / "PORT_TRACKER.md")
        _generate_port_tracker(tracker_path, "empty-proj", [])
        assert os.path.exists(tracker_path)
        content = open(tracker_path).read()
        assert "0%" in content
