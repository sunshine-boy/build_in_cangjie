"""tests/test_utils.py — 工具函数测试

P3-3: utils re-export 块已删, 本测试 import 直指真实模块
"""
import os
import tempfile
import json
import yaml
from cjc.utils import (
    print_status, format_step, print_handoff, timestamp,
    log_json, enable_json_logging,
)
from cjc.io_helpers import (
    load_yaml, save_yaml, load_json, save_json, save_text, load_text,
    save_build_context, load_build_context,
)
from cjc.cmd import run_cmd


class TestYamlIO:
    def test_save_load_yaml(self, temp_dir):
        path = os.path.join(temp_dir, "test.yaml")
        data = {"key": "value", "number": 42, "list": [1, 2, 3]}
        save_yaml(path, data)
        loaded = load_yaml(path)
        assert loaded == data
    
    def test_save_yaml_creates_dirs(self, temp_dir):
        path = os.path.join(temp_dir, "sub", "deep", "test.yaml")
        save_yaml(path, {"a": 1})
        assert os.path.exists(path)


class TestJsonIO:
    def test_save_load_json(self, temp_dir):
        path = os.path.join(temp_dir, "test.json")
        data = {"name": "test", "count": 42}
        save_json(path, data)
        loaded = load_json(path)
        assert loaded == data


class TestTextIO:
    def test_save_load_text(self, temp_dir):
        path = os.path.join(temp_dir, "test.txt")
        content = "hello\nworld"
        save_text(path, content)
        loaded = load_text(path)
        assert loaded == content


class TestRunCmd:
    def test_run_simple_command(self):
        result = run_cmd("echo hello")
        assert result["success"]
        assert "hello" in result["stdout"]
    
    def test_run_invalid_command(self):
        result = run_cmd("nonexistent_command_xyz 2>/dev/null")
        assert not result["success"]
    
    def test_run_with_timeout(self):
        result = run_cmd("echo quick", timeout=5)
        assert result["success"]


class TestFormatFunctions:
    def test_format_step(self):
        output = format_step("Test Step")
        assert "Test Step" in output
        assert "─" in output
    
    def test_timestamp(self):
        ts = timestamp()
        assert len(ts) > 10
        assert ":" in ts
    
    def test_print_handoff(self):
        # 不应抛出异常
        print_handoff("test/proj", "1.0", "Step4", "Test error")
        print_handoff("test/proj", "1.0", "Step4", "Test error", deps=["dep1", "dep2"])


class TestPrintStatus:
    def test_all_levels(self, capsys):
        for level in ["INFO", "OK", "WARN", "ERROR", "STEP"]:
            print_status(f"test {level}", level)
        captured = capsys.readouterr()
        assert "test INFO" in captured.out
        assert "test ERROR" in captured.out


class TestBuildContext:
    def test_save_load_context(self, temp_dir):
        import cjc.config as cfg
        old_dir = cfg.BUILD_CONTEXT_DIR
        cfg.BUILD_CONTEXT_DIR = temp_dir
        try:
            save_build_context("test/proj", "1.0", CURRENT_STEP="Step4", LAST_ERROR="test")
            ctx = load_build_context("test-proj", "1.0")  # / 转 -
            assert "PROJECT" in ctx
            assert "CURRENT_STEP" in ctx
        finally:
            cfg.BUILD_CONTEXT_DIR = old_dir


class TestStructuredLogging:
    def test_log_json_no_file(self, capsys):
        enable_json_logging(None)
        log_json("test_event", {"key": "value"})
    
    def test_enable_json_file(self, temp_dir):
        logfile = os.path.join(temp_dir, "test.jsonl")
        enable_json_logging(logfile)
        log_json("test_event", {"key": "value"})
        assert os.path.exists(logfile)
        with open(logfile) as f:
            line = f.readline()
            data = json.loads(line)
            assert data["event"] == "test_event"
            assert data["key"] == "value"
