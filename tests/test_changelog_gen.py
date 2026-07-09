"""tests/test_changelog_gen.py — CHANGELOG 自动更新测试 (P1-5)

覆盖:
  - _classify_commit: commit 分类
  - _get_last_changelog_version: 提取最新版本
  - _add_version_header: 添加版本标题
  - cmd_changelog: CLI 入口
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestClassifyCommit:
    """_classify_commit commit 分类"""

    def test_feat(self):
        from cjc.changelog_gen import _classify_commit
        assert _classify_commit("feat: add new parser") == "新功能"
        assert _classify_commit("feat(core): add support") == "新功能"

    def test_fix(self):
        from cjc.changelog_gen import _classify_commit
        assert _classify_commit("fix: resolve crash") == "修复"

    def test_docs(self):
        from cjc.changelog_gen import _classify_commit
        assert _classify_commit("docs: update README") == "文档"

    def test_refactor(self):
        from cjc.changelog_gen import _classify_commit
        assert _classify_commit("refactor: extract module") == "重构"

    def test_test(self):
        from cjc.changelog_gen import _classify_commit
        assert _classify_commit("test: add unit tests") == "测试"

    def test_chore(self):
        from cjc.changelog_gen import _classify_commit
        assert _classify_commit("chore: bump deps") == "工程"

    def test_ci(self):
        from cjc.changelog_gen import _classify_commit
        assert _classify_commit("ci: fix workflow") == "CI"

    def test_unknown(self):
        from cjc.changelog_gen import _classify_commit
        assert _classify_commit("random message") == "其他"
        assert _classify_commit("WIP: something") == "其他"


class TestGetLastChangelogVersion:
    """_get_last_changelog_version 提取最新版本"""

    def test_finds_version(self, tmp_path):
        from cjc import changelog_gen as cg
        orig = cg.CHANGELOG_FILE
        try:
            fp = tmp_path / "CHANGELOG.md"
            fp.write_text("# CHANGELOG\n\n## v1.2.3\n\n- fix bug\n\n## v1.2.2\n\n- old\n")
            cg.CHANGELOG_FILE = str(fp)
            assert cg._get_last_changelog_version() == "1.2.3"
        finally:
            cg.CHANGELOG_FILE = orig

    def test_no_changelog(self, tmp_path):
        from cjc import changelog_gen as cg
        orig = cg.CHANGELOG_FILE
        try:
            cg.CHANGELOG_FILE = str(tmp_path / "NONEXISTENT.md")
            assert cg._get_last_changelog_version() is None
        finally:
            cg.CHANGELOG_FILE = orig

    def test_no_version_found(self, tmp_path):
        from cjc import changelog_gen as cg
        orig = cg.CHANGELOG_FILE
        try:
            fp = tmp_path / "CHANGELOG.md"
            fp.write_text("# CHANGELOG\n\n- nothing\n")
            cg.CHANGELOG_FILE = str(fp)
            assert cg._get_last_changelog_version() is None
        finally:
            cg.CHANGELOG_FILE = orig


class TestAddVersionHeader:
    """_add_version_header 添加版本标题"""

    def test_creates_new_file(self, tmp_path):
        from cjc import changelog_gen as cg
        orig = cg.CHANGELOG_FILE
        try:
            cg.CHANGELOG_FILE = str(tmp_path / "CHANGELOG.md")
            cg._add_version_header("1.0.0")
            content = (tmp_path / "CHANGELOG.md").read_text()
            assert "v1.0.0" in content
        finally:
            cg.CHANGELOG_FILE = orig

    def test_adds_to_existing(self, tmp_path):
        from cjc import changelog_gen as cg
        orig = cg.CHANGELOG_FILE
        try:
            fp = tmp_path / "CHANGELOG.md"
            fp.write_text("# CHANGELOG\n\n## v1.0.0 (2026-01-01)\n\n- initial\n")
            cg.CHANGELOG_FILE = str(fp)
            cg._add_version_header("2.0.0")
            content = fp.read_text()
            assert "v2.0.0" in content
            assert "v1.0.0" in content  # 保留旧版本
        finally:
            cg.CHANGELOG_FILE = orig

    def test_skips_duplicate(self, tmp_path, capsys):
        from cjc import changelog_gen as cg
        orig = cg.CHANGELOG_FILE
        try:
            fp = tmp_path / "CHANGELOG.md"
            fp.write_text("# CHANGELOG\n\n## v1.0.0\n\n- initial\n")
            cg.CHANGELOG_FILE = str(fp)
            cg._add_version_header("1.0.0")
            captured = capsys.readouterr()
            assert "已存在" in captured.out
        finally:
            cg.CHANGELOG_FILE = orig


class TestCmdChangelog:
    """cmd_changelog CLI 入口"""

    def test_no_args_shows_usage(self, capsys):
        from cjc.changelog_gen import cmd_changelog
        cmd_changelog([])
        captured = capsys.readouterr()
        assert "用法" in captured.out or "generate" in captured.out

    def test_show_no_file(self, capsys, tmp_path):
        from cjc import changelog_gen as cg
        from cjc.changelog_gen import cmd_changelog
        orig = cg.CHANGELOG_FILE
        try:
            cg.CHANGELOG_FILE = str(tmp_path / "NONEXISTENT.md")
            cmd_changelog(["show"])
            captured = capsys.readouterr()
            assert "不存在" in captured.out
        finally:
            cg.CHANGELOG_FILE = orig

    def test_generate_entry_structure(self):
        """验证 _generate_entry 输出结构"""
        from cjc.changelog_gen import _generate_entry
        commits = [
            {"hash": "abc123", "message": "feat: add feature"},
            {"hash": "def456", "message": "fix: resolve bug"},
            {"hash": "ghi789", "message": "docs: update readme"},
        ]
        entry = _generate_entry(commits, "1.0.0")
        assert "## v1.0.0" in entry
        assert "新功能" in entry
        assert "修复" in entry
        assert "文档" in entry
        assert "3 次提交" in entry
