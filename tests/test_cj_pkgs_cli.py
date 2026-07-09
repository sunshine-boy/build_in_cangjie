"""tests/test_cj_pkgs_cli.py — cj-pkgs CLI 协议测试

覆盖:
  - _resolve_pkg_path: URL 解析
  - _push_data / _pull_data: 缓存读写
  - _exists_data: 缓存存在性检查
  - cli_list: 列表命令 (无本地目录时)
  - cmd_cj_pkgs: CLI 子命令分发
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestResolvePkgPath:
    """_resolve_pkg_path URL 解析"""

    def test_parses_cj_pkgs_url(self):
        """cj-pkgs:// 格式正确解析"""
        from cjc.cj_pkgs_cli import _resolve_pkg_path, _CJ_PKGS_ROOT
        url = "cj-pkgs://test_proj/1.0.0/abc.cache.gz"
        path = _resolve_pkg_path(url)
        expected = os.path.join(_CJ_PKGS_ROOT, "packages", "cache",
                                "test_proj", "1.0.0", "abc.cache.gz")
        assert path == os.path.normpath(expected)

    def test_rejects_other_protocols(self):
        """非 cj-pkgs:// 协议应报错"""
        from cjc.cj_pkgs_cli import _resolve_pkg_path
        with pytest.raises(ValueError):
            _resolve_pkg_path("http://example.com/pkg")


class TestPushPullExists:
    """_push_data / _pull_data / _exists_data 缓存读写"""

    def test_push_then_exists(self):
        """推送后存在性检查返回 True"""
        from cjc.cj_pkgs_cli import _push_data, _exists_data
        from cjc.cj_pkgs_cli import _resolve_pkg_path
        import tempfile, shutil

        # 临时替换 CJ_PKGS_DIR (通过重写 _resolve_pkg_path 的副作用难以隔离)
        # 用临时目录作为缓存根
        with tempfile.TemporaryDirectory() as tmpdir:
            from cjc import cj_pkgs_cli as mod
            orig_root = mod._CJ_PKGS_ROOT
            try:
                mod._CJ_PKGS_ROOT = tmpdir
                mod.CJ_PKGS_DIR = os.path.join(tmpdir, "packages")
                url = "cj-pkgs://test-pkg/1.0.0/data.cache"
                data = b"hello cj-pkgs test"
                assert _push_data(url, data)
                assert _exists_data(url)
            finally:
                mod._CJ_PKGS_ROOT = orig_root
                mod.CJ_PKGS_DIR = os.path.join(orig_root, "packages")

    def test_push_then_pull(self):
        """推送后拉取数据一致"""
        from cjc.cj_pkgs_cli import _push_data, _pull_data
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            from cjc import cj_pkgs_cli as mod
            orig_root = mod._CJ_PKGS_ROOT
            try:
                mod._CJ_PKGS_ROOT = tmpdir
                mod.CJ_PKGS_DIR = os.path.join(tmpdir, "packages")
                url = "cj-pkgs://test-pkg/1.0.0/data.cache"
                data = b"test data for pull"
                assert _push_data(url, data)
                pulled = _pull_data(url)
                assert pulled == data
            finally:
                mod._CJ_PKGS_ROOT = orig_root
                mod.CJ_PKGS_DIR = os.path.join(orig_root, "packages")

    def test_exists_missing(self):
        """不存在的缓存返回 False"""
        from cjc.cj_pkgs_cli import _exists_data
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            from cjc import cj_pkgs_cli as mod
            orig_root = mod._CJ_PKGS_ROOT
            try:
                mod._CJ_PKGS_ROOT = tmpdir
                mod.CJ_PKGS_DIR = os.path.join(tmpdir, "packages")
                assert not _exists_data("cj-pkgs://missing/1.0.0/no.cache")
            finally:
                mod._CJ_PKGS_ROOT = orig_root
                mod.CJ_PKGS_DIR = os.path.join(orig_root, "packages")


class TestCmdCjPkgs:
    """cmd_cj_pkgs CLI 子命令分发"""

    def test_no_args_shows_usage(self, capsys):
        """无参数显示用法"""
        from cjc.cj_pkgs_cli import cmd_cj_pkgs
        cmd_cj_pkgs([])
        captured = capsys.readouterr()
        assert "用法" in captured.out
        assert "push" in captured.out
        assert "git-push" in captured.out

    def test_list_no_local_dir(self, capsys):
        """list 在没有本地 cj-pkgs 时显示 WARN"""
        from cjc.cj_pkgs_cli import cmd_cj_pkgs
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            from cjc import cj_pkgs_cli as mod
            orig_root = mod._CJ_PKGS_ROOT
            try:
                mod._CJ_PKGS_ROOT = tmpdir
                mod.CJ_PKGS_DIR = os.path.join(tmpdir, "packages")
                cmd_cj_pkgs(["list"])
            finally:
                mod._CJ_PKGS_ROOT = orig_root
                mod.CJ_PKGS_DIR = os.path.join(orig_root, "packages")

        captured = capsys.readouterr()
        assert "可用预编译包" in captured.out

    def test_git_push_no_repo(self, capsys):
        """git-push 在没有 .git 时显示 WARN"""
        from cjc.cj_pkgs_cli import _git_push_to_cj_pkgs
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            from cjc import cj_pkgs_cli as mod
            orig_root = mod._CJ_PKGS_ROOT
            try:
                mod._CJ_PKGS_ROOT = tmpdir
                result = _git_push_to_cj_pkgs(do_push=False)
                assert not result["committed"]
                assert not result["pushed"]
            finally:
                mod._CJ_PKGS_ROOT = orig_root
