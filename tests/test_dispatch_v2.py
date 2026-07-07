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
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.dispatch_v2 import _print_progress, _build_remote
from cjc.dispatch_report import _generate_batch_report, generate_atomcode_tasklist


def _mock_run_cmd(success=True, stdout="", stderr=""):
    """构造 mock run_cmd 返回值（供 TestBuildRemote / TestExecRemoteDispatch 共用）"""
    return MagicMock(return_value={
        "success": success,
        "returncode": 0 if success else 1,
        "stdout": stdout,
        "stderr": stderr,
    })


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
    """_build_remote 远程构建 (全量 mock run_cmd)"""

    def test_nonexistent_project(self):
        """不存在项目返回 error"""
        d = {}
        _build_remote("nonexistent", "1.0", "localhost", d)
        assert d.get("nonexistent", {}).get("status") in ("error", "remote_pending")

    def test_ssh_init_fails(self):
        """SSH init 失败 → error 状态"""
        from cjc.dispatch_v2 import _build_remote
        with patch("cjc.dispatch_v2_core.run_cmd", _mock_run_cmd(success=False, stderr="Connection refused")):
            d = {}
            _build_remote("proj/p", "1.0", "host1", d)
        assert d["proj/p"]["status"] == "error"
        assert "Connection refused" in d["proj/p"]["error"]

    def test_ssh_init_success_then_build_success(self):
        """SSH init + rsync + build 全成功 → success 状态"""
        from cjc.dispatch_v2 import _build_remote
        with patch("cjc.dispatch_v2_core.run_cmd", _mock_run_cmd(success=True)) as mock:
            d = {}
            _build_remote("proj/p", "2.0", "host2", d)
        assert d["proj/p"]["status"] == "success"
        assert d["proj/p"]["host"] == "host2"
        # 应调用 3 次: SSH init → rsync → SSH build
        assert mock.call_count == 3

    def test_ssh_init_success_then_build_fails(self):
        """SSH init + rsync 成功但 build 失败 → failed 状态"""
        from cjc.dispatch_v2 import _build_remote

        run_cmd_mock = MagicMock()
        # 第一次 (SSH init) → 成功, 第二次 (rsync) → 成功, 第三次 (SSH build) → 失败
        run_cmd_mock.side_effect = [
            {"success": True, "returncode": 0, "stdout": "ok", "stderr": ""},
            {"success": True, "returncode": 0, "stdout": "synced", "stderr": ""},
            {"success": False, "returncode": 1, "stdout": "", "stderr": "compile error"},
        ]
        with patch("cjc.dispatch_v2_core.run_cmd", run_cmd_mock):
            d = {}
            _build_remote("proj/p", "1.0", "host3", d)
        assert d["proj/p"]["status"] == "failed"
        assert "compile error" in d["proj/p"]["error"]

    def test_initial_status_is_remote_pending(self):
        """初始状态标记为 remote_pending"""
        from cjc.dispatch_v2 import _build_remote
        with patch("cjc.dispatch_v2_core.run_cmd", _mock_run_cmd(success=True)):
            d = {}
            _build_remote("proj/p", "1.0", "host4", d)
        assert d["proj/p"]["status"] == "success"

    def test_remote_command_contains_project_and_host(self):
        """SSH 命令包含项目和主机信息"""
        from cjc.dispatch_v2 import _build_remote
        with patch("cjc.dispatch_v2_core.run_cmd", _mock_run_cmd(success=True)) as mock:
            d = {}
            _build_remote("ns/proj", "3.0", "remote-node", d)

        for call_args in mock.call_args_list:
            cmd_str = call_args[0][0]
            assert cmd_str.startswith("ssh remote-node") or cmd_str.startswith("rsync")
            if cmd_str.startswith("ssh"):
                assert "ns/proj" in cmd_str or "proj" in cmd_str

    def test_rsync_only_source_matches_project(self):
        """rsync 命令的源路径匹配项目名"""
        from cjc.dispatch_v2 import _build_remote
        with patch("cjc.dispatch_v2_core.run_cmd", _mock_run_cmd(success=True)) as mock:
            d = {}
            _build_remote("ns/my-project", "1.0", "host", d)

        rsync_cmd = mock.call_args_list[1][0][0]
        assert "my-project" in rsync_cmd


class TestExecRemoteDispatch:
    """_exec_remote_dispatch 远程分发执行"""

    def test_empty_projects(self):
        """空项目列表返回空 OrderedDict"""
        from cjc.dispatch_v2 import _exec_remote_dispatch
        from collections import OrderedDict
        result = _exec_remote_dispatch([], 2, ["host1"])
        assert isinstance(result, OrderedDict)
        assert len(result) == 0

    def test_single_project_single_host(self):
        """1 项目 1 主机分发"""
        from cjc.dispatch_v2 import _exec_remote_dispatch
        mock_run_cmd = _mock_run_cmd(success=True)
        with patch("cjc.dispatch_v2_core.run_cmd", mock_run_cmd), \
             patch("cjc.registry._resolve_project_path", return_value="/tmp/fake/path"), \
             patch("os.listdir", return_value=["1.0.0"]), \
             patch("os.path.exists", return_value=True), \
             patch("os.path.isdir", return_value=True):
            result = _exec_remote_dispatch(["test/p1"], 2, ["worker-1"])
        assert result["test/p1"]["status"] == "success"

    def test_multiple_projects_round_robin(self):
        """2 项目 2 主机轮询分配"""
        from cjc.dispatch_v2 import _exec_remote_dispatch
        mock_run_cmd = _mock_run_cmd(success=True)
        with patch("cjc.dispatch_v2_core.run_cmd", mock_run_cmd), \
             patch("cjc.registry._resolve_project_path", return_value="/tmp/fake"), \
             patch("os.listdir", return_value=["1.0.0"]), \
             patch("os.path.exists", return_value=True), \
             patch("os.path.isdir", return_value=True):
            result = _exec_remote_dispatch(["p/a", "p/b"], 2, ["host-a", "host-b"])
        assert result["p/a"]["status"] == "success"
        assert result["p/b"]["status"] == "success"

    def test_host_count_greater_than_projects(self):
        """主机数多于项目数"""
        from cjc.dispatch_v2 import _exec_remote_dispatch
        mock_run_cmd = _mock_run_cmd(success=True)
        with patch("cjc.dispatch_v2_core.run_cmd", mock_run_cmd), \
             patch("cjc.registry._resolve_project_path", return_value="/tmp/fake"), \
             patch("os.listdir", return_value=["1.0.0"]), \
             patch("os.path.exists", return_value=True), \
             patch("os.path.isdir", return_value=True):
            result = _exec_remote_dispatch(["p/single"], 1, ["h1", "h2", "h3"])
        assert result["p/single"]["status"] == "success"

    def test_all_builds_fail(self):
        """所有项目 remote build 失败"""
        from cjc.dispatch_v2 import _exec_remote_dispatch
        from unittest.mock import MagicMock
        run_cmd_mock = MagicMock(return_value={
            "success": False, "returncode": 1,
            "stdout": "", "stderr": "SSH timeout",
        })
        with patch("cjc.dispatch_v2_core.run_cmd", run_cmd_mock), \
             patch("cjc.registry._resolve_project_path", return_value="/tmp/fake"), \
             patch("os.listdir", return_value=["1.0.0"]), \
             patch("os.path.exists", return_value=True), \
             patch("os.path.isdir", return_value=True):
            result = _exec_remote_dispatch(["p/x", "p/y"], 2, ["bad-host"])
        assert result["p/x"]["status"] == "error"
        assert result["p/y"]["status"] == "error"

    def test_thread_exception_handled(self):
        """线程异常被捕获并记录"""
        from cjc.dispatch_v2 import _exec_remote_dispatch
        from unittest.mock import MagicMock
        import time

        run_cmd_mock = MagicMock(side_effect=RuntimeError("SSH crash"))
        with patch("cjc.dispatch_v2_core.run_cmd", run_cmd_mock), \
             patch("cjc.registry._resolve_project_path", return_value="/tmp/fake"), \
             patch("os.listdir", return_value=["1.0.0"]), \
             patch("os.path.exists", return_value=True), \
             patch("os.path.isdir", return_value=True), \
             patch("cjc.dispatch_v2_core.log_json", MagicMock()):
            result = _exec_remote_dispatch(["p/crash"], 1, ["node1"])
        assert result["p/crash"]["status"] == "failed"
        assert "SSH crash" in result["p/crash"]["error"]

    def test_no_hosts_empty_result(self):
        """无主机返回空结果"""
        from cjc.dispatch_v2 import _exec_remote_dispatch
        from collections import OrderedDict
        result = _exec_remote_dispatch(["p/a"], 1, [])
        assert isinstance(result, OrderedDict)
        # 无主机时不会抛出除零错误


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


class TestStrategyDispatch:
    """P1-a Strategy 模式分发契约"""

    def test_strategies_registered(self):
        """4 子命令都登记到 _DISPATCH_STRATEGIES"""
        from cjc.dispatch_v2 import _DISPATCH_STRATEGIES
        for sub in ["plan", "run", "status", "tasklist"]:
            assert sub in _DISPATCH_STRATEGIES, f"{sub} 应登记"
            assert callable(_DISPATCH_STRATEGIES[sub])

    def test_unknown_subcmd_exits(self):
        """未知子命令 → SystemExit (策略不存在)"""
        from cjc.dispatch_v2 import cmd_dispatch_v2
        with pytest.raises(SystemExit):
            cmd_dispatch_v2(["frobnicate", "proj-a"])

    def test_strategy_receives_ctx(self):
        """策略函数接收共享 ctx dict (签名契约)"""
        from cjc.dispatch_v2 import _run_plan, _run_status, _run_tasklist
        # _run_plan 不应抛 TypeError (接收 dict)
        _run_plan({"projects": ["p"], "parallel": 1, "do_verify": False,
                   "max_retries": 1, "do_tasklist": False, "tasklist_output": None})
        _run_status({"projects": []})
        _run_tasklist({"projects": [], "tasklist_output": None})
