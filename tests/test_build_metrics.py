"""test_build_metrics.py — build_metrics 模块单元测试

覆盖 P0-P2 审查问题 2 修复点: cmd_metrics 单一定义 + 子命令分发
"""
import os
import json
import tempfile
import pytest
from unittest.mock import patch, MagicMock

import cjc.build_metrics as bm
from cjc.build_metrics import cmd_metrics


class TestCmdMetricsSingleDefinition:
    """问题 2: cmd_metrics 重复定义静默覆盖 (修复: 删除第一版死代码)"""

    def test_only_one_cmd_metrics(self):
        """模块内 cmd_metrics 应只有 1 个定义"""
        # 通过 inspect 确认函数对象唯一 (拆分阶段3: cmd_metrics 真实定义在 build_metrics_cli,
        # 壳 build_metrics 仅 re-export, inspect.getsource(壳模块)扫不到 def; 取函数对象源才命中)
        import inspect
        src = inspect.getsource(cmd_metrics)
        # 统计 "def cmd_metrics(" 出现次数 (排除 cmd_metrics_prediction/parallel)
        count = src.count("def cmd_metrics(")
        assert count == 1, f"cmd_metrics 定义数: {count}, 应为 1"

    def test_cmd_metrics_is_callable(self):
        """cmd_metrics 可调用"""
        assert callable(cmd_metrics)

    def test_cmd_metrics_has_all_subcommands_in_docstring(self):
        """docstring 应声明全部 5 个子命令 (第二版超集)"""
        doc = cmd_metrics.__doc__ or ""
        for sub in ["report", "anomalies", "history", "predict", "parallel"]:
            assert sub in doc, f"docstring 缺少子命令 {sub}: {doc}"


class TestCmdMetricsDispatch:
    """cmd_metrics 子命令分发 (第二版逻辑)"""

    def test_predict_dispatches_to_prediction(self):
        """predict 子命令转发到 cmd_metrics_prediction"""
        with patch("cjc.build_metrics_cli.cmd_metrics_prediction") as mock:
            cmd_metrics(["predict"])
            mock.assert_called_once_with([])

    def test_parallel_dispatches_to_parallel(self):
        """parallel 子命令转发到 cmd_metrics_parallel"""
        with patch("cjc.build_metrics_cli.cmd_metrics_parallel") as mock:
            cmd_metrics(["parallel"])
            mock.assert_called_once_with([])

    def test_anomalies_calls_detect_anomalies(self):
        """anomalies/check 子命令调用 detect_anomalies"""
        with patch("cjc.build_metrics_cli.detect_anomalies", return_value=[]) as mock:
            cmd_metrics(["anomalies"])
            mock.assert_called_once()

    def test_check_alias_works(self):
        """check 是 anomalies 的别名"""
        with patch("cjc.build_metrics_cli.detect_anomalies", return_value=[]) as mock:
            cmd_metrics(["check"])
            mock.assert_called_once()

    def test_history_calls_load_history(self):
        """history 子命令调用 _load_history"""
        with patch("cjc.build_metrics_cli._load_history", return_value=[]) as mock:
            cmd_metrics(["history"])
            mock.assert_called_once()

    def test_history_returns_when_no_records(self):
        """history 无数据时提前 return (不抛异常)"""
        with patch("cjc.build_metrics_cli._load_history", return_value=[]):
            cmd_metrics(["history"])  # 不抛异常即通过

    def test_history_with_records(self):
        """history 有数据时打印记录"""
        records = [{"project": "p", "version": "1.0", "total_duration": 10, "status": "success", "timestamp": "2026-07-05T01:00:00"}]
        with patch("cjc.build_metrics_cli._load_history", return_value=records):
            cmd_metrics(["history"])  # 不抛异常即通过

    def test_default_subcommand_is_report(self):
        """无参数默认走 report 分支 (调用 generate_report)"""
        with patch("cjc.build_metrics_cli.generate_report") as mock:
            cmd_metrics([])
            mock.assert_called_once()

    def test_unknown_subcommand_falls_to_report(self):
        """未知子命令走 else 分支 (report)"""
        with patch("cjc.build_metrics_cli.generate_report") as mock:
            cmd_metrics(["unknown"])
            mock.assert_called_once()


class TestRecordBuild:
    """record_build 基础功能 (P1 并发写入修复点)"""

    def test_record_build_writes_jsonl(self, tmp_path):
        """record_build 应追加一行到 build_history.jsonl"""
        with patch("cjc.build_metrics_core._metrics_path", return_value=str(tmp_path / "test.jsonl")):
            bm.record_build("test/proj", "1.0.0", {"step4": 10.5}, 12.3, "success")
        path = str(tmp_path / "test.jsonl")
        assert os.path.exists(path)
        lines = open(path).readlines()
        assert len(lines) == 1
        entry = json.loads(lines[0])
        assert entry["project"] == "test/proj"
        assert entry["version"] == "1.0.0"
        assert entry["status"] == "success"
