"""tests/test_dispatch_v2.py — 批量构建调度模块 (路线图 G0)

覆盖 dispatch_v2.py 的纯函数:
  - _print_progress: 进度打印
  - _generate_batch_report: 批量报告生成
  - generate_atomcode_tasklist: 子任务清单生成
  - _build_remote: 远程构建
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.dispatch_v2 import (
    _print_progress,
    _generate_batch_report,
    generate_atomcode_tasklist,
    _build_remote,
)


class TestPrintProgress:
    """_print_progress 进度打印 (输出进度条格式)"""

    def test_single_success(self, capsys):
        """单个成功: 1/1 通过"""
        _print_progress({"p": {"status": "success", "steps_completed": 11}})
        assert "1/1 通过" in capsys.readouterr().out

    def test_single_failed(self, capsys):
        """单个失败: 1 失败"""
        _print_progress({"p": {"status": "failed", "failed_at": "Step4"}})
        assert "1 失败" in capsys.readouterr().out

    def test_mixed_statuses(self, capsys):
        """混合状态: 通过/失败/进行中"""
        s = {"a": {"status": "success"}, "b": {"status": "failed"}, "c": {"status": "building"}}
        _print_progress(s)
        out = capsys.readouterr().out
        assert "1/3 通过" in out
        assert "1 失败" in out
        assert "1 进行中" in out

    def test_verified_counts_as_success(self, capsys):
        """verified 视为通过"""
        _print_progress({"p": {"status": "verified"}})
        assert "1/1 通过" in capsys.readouterr().out

    def test_rejected_counts_as_failed(self, capsys):
        """rejected 视为失败"""
        _print_progress({"p": {"status": "rejected", "retries": 3}})
        assert "1 失败" in capsys.readouterr().out

    def test_all_completed_newline(self, capsys):
        """全部完成后输出换行"""
        _print_progress({"a": {"status": "success"}})
        out = capsys.readouterr().out
        assert out.endswith("\n")


class TestGenerateBatchReport:
    """_generate_batch_report 批量报告"""

    def test_empty_generates_file(self, tmp_path):
        """空状态也生成报告"""
        path = _generate_batch_report({}, output_dir=str(tmp_path))
        assert os.path.exists(path)
        assert "batch-report" in path

    def test_single_project(self, tmp_path):
        """单一项目的报告"""
        path = _generate_batch_report({"p": {"status": "success", "steps_completed": 11}},
                                       output_dir=str(tmp_path))
        content = open(path).read()
        assert "1/1" in content

    def test_mixed_statuses(self, tmp_path):
        """混合状态报告含通过/失败"""
        s = {"a": {"status": "success"}, "b": {"status": "failed", "failed_at": "Step4"}}
        path = _generate_batch_report(s, output_dir=str(tmp_path))
        content = open(path).read()
        assert "通过" in content
        assert "失败" in content
        assert "a" in content
        assert "b" in content


class TestGenerateAtomcodeTasklist:
    """generate_atomcode_tasklist 子任务清单"""

    def test_empty_returns_string(self):
        """空列表返回字符串"""
        r = generate_atomcode_tasklist([])
        assert isinstance(r, str) and len(r) > 0

    def test_single_project(self, tmp_path):
        """单项目生成文件"""
        out = os.path.join(str(tmp_path), "tasks.md")
        generate_atomcode_tasklist([{"id": "h/hello4cj", "version": "1.0"}], output_path=out)
        assert os.path.exists(out)
        assert "hello4cj" in open(out).read()

    def test_multiple_projects(self, tmp_path):
        """多项目清单"""
        out = os.path.join(str(tmp_path), "t2.md")
        ps = [{"id": "m/a", "version": "1"}, {"id": "m/b", "version": "2"}]
        generate_atomcode_tasklist(ps, output_path=out)
        content = open(out).read()
        assert "a" in content and "b" in content

    def test_no_output_path_returns_string(self):
        """无输出路径返回字符串"""
        r = generate_atomcode_tasklist([{"id": "t", "version": "1"}])
        assert isinstance(r, str)


class TestBuildRemote:
    """_build_remote 远程构建"""

    def test_nonexistent_project(self):
        """不存在项目返回 error"""
        d = {}
        _build_remote("nonexistent", "1.0", "localhost", d)
        assert d.get("nonexistent", {}).get("status") in ("error", "remote_pending")


class TestCLIRouting:
    """cmd_dispatch_v2 CLI 路由"""

    def test_no_args_exits(self):
        from cjc.dispatch_v2 import cmd_dispatch_v2
        with pytest.raises(SystemExit):
            cmd_dispatch_v2([])

    def test_plan_runs(self, capsys):
        from cjc.dispatch_v2 import cmd_dispatch_v2
        cmd_dispatch_v2(["plan", "proj-a"])
        assert "proj-a" in capsys.readouterr().out

    def test_status_no_error(self):
        from cjc.dispatch_v2 import cmd_dispatch_v2
        cmd_dispatch_v2(["status", "proj-a"])

    def test_remote_flag(self, capsys):
        from cjc.dispatch_v2 import cmd_dispatch_v2
        cmd_dispatch_v2(["plan", "proj-a", "--remote=node1,node2"])
        assert "proj-a" in capsys.readouterr().out
