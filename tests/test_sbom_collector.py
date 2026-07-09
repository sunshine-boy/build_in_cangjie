"""tests/test_sbom_collector.py — SBOM 聚合测试 (P3-18)

覆盖:
  - _find_all_sbom_files: 查找所有 .sbom.json
  - cmd_sbom: CLI 入口
"""
import os
import sys
import json
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestFindAllSbomFiles:
    """_find_all_sbom_files SBOM 查找"""

    def test_no_archives(self, tmp_path):
        from cjc import sbom_collector as sc
        orig = sc.ARCHIVES_DIR
        try:
            sc.ARCHIVES_DIR = str(tmp_path / "nonexistent")
            assert sc._find_all_sbom_files() == []
        finally:
            sc.ARCHIVES_DIR = orig

    def test_finds_sbom_files(self, tmp_path):
        from cjc import sbom_collector as sc
        orig = sc.ARCHIVES_DIR
        try:
            sc.ARCHIVES_DIR = str(tmp_path)
            pkg_dir = tmp_path / "test-pkg" / "1.0.0" / "packaging"
            pkg_dir.mkdir(parents=True)
            sbom = {
                "metadata": {"component": {"name": "test-pkg", "version": "1.0.0"}},
                "components": [{"name": "comp1"}],
            }
            (pkg_dir / "test-pkg-1.0.0.sbom.json").write_text(json.dumps(sbom))
            files = sc._find_all_sbom_files()
            assert len(files) == 1
            assert files[0]["package_name"] == "test-pkg"
            assert files[0]["version"] == "1.0.0"
        finally:
            sc.ARCHIVES_DIR = orig


class TestCmdSbom:
    """cmd_sbom CLI 入口"""

    def test_no_args_shows_usage(self, capsys):
        from cjc.sbom_collector import cmd_sbom
        cmd_sbom([])
        captured = capsys.readouterr()
        assert "用法" in captured.out or "collect" in captured.out

    def test_list_empty(self, capsys, tmp_path):
        from cjc import sbom_collector as sc
        from cjc.sbom_collector import cmd_sbom
        orig = sc.ARCHIVES_DIR
        try:
            sc.ARCHIVES_DIR = str(tmp_path / "empty")
            cmd_sbom(["list"])
        finally:
            sc.ARCHIVES_DIR = orig
        captured = capsys.readouterr()
        assert "未找到" in captured.out

    def test_summary_empty(self, capsys, tmp_path):
        from cjc import sbom_collector as sc
        from cjc.sbom_collector import cmd_sbom
        orig = sc.ARCHIVES_DIR
        try:
            sc.ARCHIVES_DIR = str(tmp_path / "empty")
            cmd_sbom(["summary"])
        finally:
            sc.ARCHIVES_DIR = orig
        captured = capsys.readouterr()
        assert "未找到" in captured.out
