"""tests/test_edit_tracker_git.py — 编辑追踪 git diff 测试 (P3-19)

覆盖:
  - git_diff: git 分支差异检测
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestGitDiff:
    """git_diff git 分支差异检测"""

    def test_non_git_dir(self, tmp_path):
        """非 git 仓库返回 error"""
        from cjc.edit_tracker import git_diff
        result = git_diff(str(tmp_path))
        assert "error" in result

    def test_returns_dict(self):
        """git 仓库中返回包含预期 key 的 dict"""
        from cjc.edit_tracker import git_diff
        from cjc.config import PROJECT_ROOT
        result = git_diff(PROJECT_ROOT)
        # 本工程是 git 仓库
        assert isinstance(result, dict)
        if "error" not in result:
            for key in ("modified", "added", "deleted", "untracked"):
                assert key in result
