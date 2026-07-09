"""tests/test_atomgit_api.py — AtomGit API 测试

覆盖纯函数: git_get_current_branch, git_get_user_info, _require_git_repo
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestRequireGitRepo:
    """_require_git_repo 检测"""

    def test_non_git_dir_returns_false(self, tmp_path):
        from cjc.atomgit_api import _require_git_repo
        orig = os.environ.get("PWD", "")
        try:
            os.chdir(str(tmp_path))
            from cjc import atomgit_api as mod
            old = mod.PROJECT_GIT_DIR
            mod.PROJECT_GIT_DIR = str(tmp_path / ".git")
            assert not _require_git_repo()
            mod.PROJECT_GIT_DIR = old
        finally:
            os.chdir(orig or "/")


class TestGitGetUserInfo:
    """git_get_user_info 用户信息获取"""

    def test_returns_dict(self):
        from cjc.atomgit_api import git_get_user_info
        info = git_get_user_info()
        assert isinstance(info, dict)
        assert "name" in info
        assert "email" in info
        assert "configured" in info
