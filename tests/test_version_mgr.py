"""tests/test_version_mgr.py — 版本号自动管理测试 (P1-6)

覆盖:
  - _read_current_version: 读取版本号
  - _parse_semver: 解析 semver
  - _bump_version: bump 版本
  - _update_files: 更新版本文件
  - cmd_version: CLI 入口
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestParseSemver:
    """_parse_semver 解析 semver"""

    def test_parses_valid(self):
        from cjc.version_mgr import _parse_semver
        assert _parse_semver("1.2.3") == (1, 2, 3)
        assert _parse_semver("0.0.0") == (0, 0, 0)
        assert _parse_semver("12.34.56") == (12, 34, 56)

    def test_invalid_raises(self):
        from cjc.version_mgr import _parse_semver
        with pytest.raises(ValueError):
            _parse_semver("abc")
        with pytest.raises(ValueError):
            _parse_semver("1.2")


class TestBumpVersion:
    """_bump_version bump 版本号"""

    def test_bump_patch(self):
        from cjc.version_mgr import _bump_version
        assert _bump_version("1.2.3", "patch") == "1.2.4"
        assert _bump_version("0.0.0", "patch") == "0.0.1"

    def test_bump_minor(self):
        from cjc.version_mgr import _bump_version
        assert _bump_version("1.2.3", "minor") == "1.3.0"
        assert _bump_version("0.0.0", "minor") == "0.1.0"

    def test_bump_major(self):
        from cjc.version_mgr import _bump_version
        assert _bump_version("1.2.3", "major") == "2.0.0"
        assert _bump_version("0.0.0", "major") == "1.0.0"

    def test_invalid_type_raises(self):
        from cjc.version_mgr import _bump_version
        with pytest.raises(ValueError):
            _bump_version("1.0.0", "invalid")


class TestReadCurrentVersion:
    """_read_current_version 读取版本号"""

    def test_from_version_file(self, tmp_path):
        """从 VERSION 文件读取"""
        from cjc import version_mgr as vm
        orig_root = vm.PROJECT_ROOT
        try:
            vm.PROJECT_ROOT = str(tmp_path)
            (tmp_path / "VERSION").write_text("1.0.0\n")
            vm.VERSION_FILE = str(tmp_path / "VERSION")
            assert vm._read_current_version() == "1.0.0"
        finally:
            vm.PROJECT_ROOT = orig_root

    def test_fallback_to_pyproject(self, tmp_path):
        """回退到 pyproject.toml"""
        from cjc import version_mgr as vm
        from cjc import config
        orig_root = vm.PROJECT_ROOT
        orig_config_root = config.PROJECT_ROOT
        try:
            vm.PROJECT_ROOT = str(tmp_path)
            vm.VERSION_FILE = str(tmp_path / "VERSION")
            (tmp_path / "pyproject.toml").write_text(
                '[project]\nversion = "2.0.0"\n')
            assert vm._read_current_version() == "2.0.0"
        finally:
            vm.PROJECT_ROOT = orig_root
            config.PROJECT_ROOT = orig_config_root

    def test_default_when_missing(self, tmp_path):
        """无版本文件返回 0.0.0"""
        from cjc import version_mgr as vm
        orig_root = vm.PROJECT_ROOT
        try:
            vm.PROJECT_ROOT = str(tmp_path)
            vm.VERSION_FILE = str(tmp_path / "VERSION")
            assert vm._read_current_version() == "0.0.0"
        finally:
            vm.PROJECT_ROOT = orig_root


class TestUpdateFiles:
    """_update_files 更新版本文件"""

    def test_updates_pyproject(self, tmp_path):
        """更新 pyproject.toml"""
        from cjc import version_mgr as vm
        orig_root = vm.PROJECT_ROOT
        try:
            vm.PROJECT_ROOT = str(tmp_path)
            pyproject = tmp_path / "pyproject.toml"
            pyproject.write_text('[project]\nversion = "1.0.0"\n')
            vm._VERSION_FILES = [
                ("pyproject.toml", r'^version\s*=\s*"[^"]+"',
                 'version = "{version}"'),
            ]
            changes = vm._update_files("2.0.0")
            assert len(changes) == 1
            content = pyproject.read_text()
            assert 'version = "2.0.0"' in content
        finally:
            vm.PROJECT_ROOT = orig_root

    def test_dry_run(self, tmp_path):
        """dry-run 模式不修改文件"""
        from cjc import version_mgr as vm
        orig_root = vm.PROJECT_ROOT
        try:
            vm.PROJECT_ROOT = str(tmp_path)
            pyproject = tmp_path / "pyproject.toml"
            pyproject.write_text('[project]\nversion = "1.0.0"\n')
            vm._VERSION_FILES = [
                ("pyproject.toml", r'^version\s*=\s*"[^"]+"',
                 'version = "{version}"'),
            ]
            changes = vm._update_files("2.0.0", dry_run=True)
            assert len(changes) == 1
            content = pyproject.read_text()
            assert 'version = "1.0.0"' in content  # unchanged
        finally:
            vm.PROJECT_ROOT = orig_root


class TestCmdVersion:
    """cmd_version CLI 入口"""

    def test_show_version(self, capsys):
        """显示版本"""
        from cjc.version_mgr import cmd_version
        cmd_version([])
        captured = capsys.readouterr()
        assert "当前版本" in captured.out or captured.out.strip() != ""

    def test_bump_invalid_type(self, capsys):
        """bump 参数错误时退出"""
        from cjc.version_mgr import cmd_version
        with pytest.raises(SystemExit):
            cmd_version(["bump", "invalid"])
