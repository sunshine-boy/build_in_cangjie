"""tests/test_archives_cleanup.py — archives 目录清理测试 (P1-8)

覆盖:
  - _get_dir_size: 目录大小计算
  - _get_ttl_candidates: 过期版本检测
  - _cleanup: 清理执行
  - cmd_archives: CLI 入口
"""
import os
import sys
import time
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestGetDirSize:
    """_get_dir_size 目录大小计算"""

    def test_empty_dir(self, tmp_path):
        from cjc.archives_cleanup import _get_dir_size
        assert _get_dir_size(str(tmp_path)) == 0

    def test_with_files(self, tmp_path):
        from cjc.archives_cleanup import _get_dir_size
        (tmp_path / "a.txt").write_text("hello")
        (tmp_path / "sub" / "b.txt").parent.mkdir(parents=True)
        (tmp_path / "sub" / "b.txt").write_text("world" * 100)
        size = _get_dir_size(str(tmp_path))
        assert size > 0

    def test_non_existent(self):
        from cjc.archives_cleanup import _get_dir_size
        assert _get_dir_size("/nonexistent") == 0


class TestGetTtlCandidates:
    """_get_ttl_candidates 过期版本检测"""

    def test_no_archives(self, tmp_path):
        from cjc import archives_cleanup as ac
        orig = ac.ARCHIVES_DIR
        try:
            ac.ARCHIVES_DIR = str(tmp_path / "nonexistent")
            candidates = ac._get_ttl_candidates(days=1)
            assert candidates == []
        finally:
            ac.ARCHIVES_DIR = orig

    def test_fresh_version_not_included(self, tmp_path):
        """新建版本 (最近修改) 不应被列为过期"""
        from cjc import archives_cleanup as ac
        orig = ac.ARCHIVES_DIR
        try:
            ac.ARCHIVES_DIR = str(tmp_path)
            ver_path = tmp_path / "test-proj" / "1.0.0"
            ver_path.mkdir(parents=True)
            (ver_path / "manifest.yaml").write_text("build_status: success\n")
            # 确保目录 mtime 是当前时间
            candidates = ac._get_ttl_candidates(days=365)  # TTL=1年
            assert len(candidates) == 0  # 新创建的目录不会过期
        finally:
            ac.ARCHIVES_DIR = orig


class TestCleanup:
    """_cleanup 清理执行"""

    def test_dry_run(self, tmp_path):
        """dry-run 不删除"""
        from cjc.archives_cleanup import _cleanup, _get_dir_size
        # 构造一个旧版本的候选
        candidates = [{
            "project": "test-proj",
            "version": "0.1.0",
            "path": str(tmp_path / "old-version"),
            "mtime": 0,
            "age_days": 999,
            "size": 100,
            "build_status": "unknown",
        }]
        (tmp_path / "old-version").mkdir()
        result = _cleanup(candidates, dry_run=True)
        assert result["removed"] == 1  # dry-run 计数
        assert os.path.isdir(tmp_path / "old-version")  # 未实际删除

    def test_removes_directory(self, tmp_path):
        """实际删除目录"""
        from cjc.archives_cleanup import _cleanup
        old = tmp_path / "old-version"
        old.mkdir()
        candidates = [{
            "project": "test-proj",
            "version": "0.1.0",
            "path": str(old),
            "mtime": 0,
            "age_days": 999,
            "size": 100,
            "build_status": "unknown",
        }]
        result = _cleanup(candidates, dry_run=False)
        assert result["removed"] == 1
        assert not os.path.exists(str(old))


class TestCmdArchives:
    """cmd_archives CLI 入口"""

    def test_no_args_shows_usage(self, capsys):
        from cjc.archives_cleanup import cmd_archives
        cmd_archives([])
        captured = capsys.readouterr()
        assert "用法" in captured.out or "cleanup" in captured.out

    def test_cleanup_dry_run(self, capsys, tmp_path):
        """cleanup --dry-run 显示但不删除"""
        from cjc import archives_cleanup as ac
        from cjc.archives_cleanup import cmd_archives
        orig = ac.ARCHIVES_DIR
        try:
            ac.ARCHIVES_DIR = str(tmp_path)
            ver = tmp_path / "test" / "0.1.0"
            ver.mkdir(parents=True)
            # 修改 mtime 为过去时间
            old_time = time.time() - 30 * 86400  # 30天前
            os.utime(str(ver), (old_time, old_time))
            cmd_archives(["cleanup", "--days=1", "--dry-run"])
        finally:
            ac.ARCHIVES_DIR = orig
        captured = capsys.readouterr()
        assert "DRY-RUN" in captured.out

    def test_status_empty(self, capsys, tmp_path):
        """空 archives 显示信息"""
        from cjc import archives_cleanup as ac
        from cjc.archives_cleanup import cmd_archives
        orig = ac.ARCHIVES_DIR
        try:
            ac.ARCHIVES_DIR = str(tmp_path / "empty-archives")
            cmd_archives(["status"])
        finally:
            ac.ARCHIVES_DIR = orig
        captured = capsys.readouterr()
        # 不崩溃即可
        assert captured.out is not None or captured.err is not None
