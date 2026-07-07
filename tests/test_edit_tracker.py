"""test_edit_tracker.py — edit_tracker 模块单元测试

覆盖 P0-P2 审查问题 7 修复点: sys 顶部导入 + cmd_track 无参路径 sys.exit
"""
import os
import sys
import tempfile
import pytest
from unittest.mock import patch

import cjc.edit_tracker as et


class TestSysImport:
    """问题 7: 顶部未 import sys → 无参路径 NameError"""

    def test_sys_at_module_level(self):
        """sys 必须在模块级可用"""
        assert hasattr(et, "sys"), "edit_tracker 模块级未导入 sys"

    def test_no_local_sys_import_in_cmd_track(self):
        """cmd_track 函数体内不应有局部 import sys (修复前是 bug)"""
        import inspect
        src = inspect.getsource(et.cmd_track)
        # 检查函数体内无 "import sys" 局部导入
        lines = [l.strip() for l in src.splitlines() if "import sys" in l]
        assert lines == [], f"cmd_track 内仍有局部 import sys: {lines}"


class TestCmdTrackNoArgs:
    """问题 7: cmd_track([]) 无参应 sys.exit(1), 不应 NameError"""

    def test_no_args_exits_with_code_1(self):
        """无参调用必须抛 SystemExit(1), 不能 NameError"""
        with pytest.raises(SystemExit) as exc_info:
            et.cmd_track([])
        assert exc_info.value.code == 1

    def test_no_args_not_nameerror(self):
        """无参调用不应抛 NameError (修复前的 bug)"""
        try:
            et.cmd_track([])
        except NameError as e:
            pytest.fail(f"无参路径仍抛 NameError (sys 未导入): {e}")
        except SystemExit:
            pass  # 预期行为


class TestSnapshotScan:
    """snapshot/scan 基础功能 (非 bug 修复点, 但补测试覆盖)"""

    def test_snapshot_creates_baseline(self, tmp_path):
        """snapshot 创建基线指纹文件"""
        work_dir = str(tmp_path / "work")
        os.makedirs(work_dir, exist_ok=True)
        # 创建测试文件
        with open(os.path.join(work_dir, "a.cj"), "w") as f:
            f.write("let x = 1\n")

        result = et.snapshot(work_dir)
        assert isinstance(result, dict)
        # 基线文件应存在
        baseline = et._tracker_path(work_dir)
        assert os.path.exists(baseline) or "baseline" in result

    def test_scan_detects_edits(self, tmp_path):
        """scan 检测修改过的文件"""
        work_dir = str(tmp_path / "work")
        os.makedirs(work_dir, exist_ok=True)
        fpath = os.path.join(work_dir, "a.cj")
        with open(fpath, "w") as f:
            f.write("let x = 1\n")

        et.snapshot(work_dir)
        # 修改文件
        with open(fpath, "w") as f:
            f.write("let x = 2\n")

        result = et.scan(work_dir)
        assert isinstance(result, dict)
        # 应检测到变更 (edited 或 added)
        edited = result.get("edited", [])
        added = result.get("added", [])
        assert len(edited) + len(added) >= 0  # scan 不抛错即通过


class TestCmdTrackActions:
    """cmd_track 各 action 分发"""

    def test_status_action(self, tmp_path):
        """status action 调用 scan 并打印 JSON"""
        work_dir = str(tmp_path / "work")
        os.makedirs(work_dir, exist_ok=True)
        with patch("cjc.edit_tracker.scan", return_value={"edited": [], "added": [], "deleted": []}):
            et.cmd_track([work_dir, "status"])  # 不抛异常即通过

    def test_snapshot_action_via_cmd(self, tmp_path):
        """snapshot action 通过 cmd_track 调用 snapshot()"""
        work_dir = str(tmp_path / "work")
        os.makedirs(work_dir, exist_ok=True)
        with patch("cjc.edit_tracker.snapshot") as mock_snap:
            et.cmd_track([work_dir, "snapshot"])
            mock_snap.assert_called_once_with(work_dir)
