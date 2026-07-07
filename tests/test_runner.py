"""tests/test_runner.py — cjc.runner 测试/lint/覆盖率快捷入口测试

覆盖 runner.py 的核心路径:
  - cmd_test: 调 cjpm test (成功/失败)
  - cmd_lint: 调 cjfmt + cjlint (格式 + 静态检查)
  - cmd_cov: 调 cjcov 生成覆盖率报告
全 mock run_cmd, 不真实调 cjpm
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.runner import cmd_test, cmd_lint, cmd_cov
import cjc.runner


def test_cmd_test_success(monkeypatch, capsys):
    monkeypatch.setattr(cjc.runner, "run_cmd", lambda *a, **kw: {"success": True, "stdout": "all pass", "stderr": ""})
    cmd_test([])
    out = capsys.readouterr().out
    assert "测试通过" in out


def test_cmd_test_failure(monkeypatch, capsys):
    monkeypatch.setattr(cjc.runner, "run_cmd", lambda *a, **kw: {"success": False, "stdout": "1 failed", "stderr": "err"})
    cmd_test([])
    out = capsys.readouterr().out
    assert "测试失败" in out
    assert "1 failed" in out


def test_cmd_test_uses_arg_as_project_dir(monkeypatch, capsys):
    captured = {}
    def fake(cmd, cwd=None, **kw):
        captured["cwd"] = cwd
        return {"success": True, "stdout": "", "stderr": ""}
    monkeypatch.setattr(cjc.runner, "run_cmd", fake)
    cmd_test(["/my/proj"])
    assert captured["cwd"] == "/my/proj"


def test_cmd_lint_format_ok_lint_ok(monkeypatch, capsys):
    def fake(cmd, cwd=None, **kw):
        if "cjfmt" in cmd:
            return {"success": True, "stdout": "", "stderr": ""}
        if "cjlint" in cmd:
            return {"success": True, "stdout": "", "stderr": ""}
        return {"success": False, "stdout": "", "stderr": ""}
    monkeypatch.setattr(cjc.runner, "run_cmd", fake)
    cmd_lint([])
    out = capsys.readouterr().out
    assert "格式正确" in out
    assert "静态检查通过" in out


def test_cmd_lint_format_issues(monkeypatch, capsys):
    def fake(cmd, cwd=None, **kw):
        if "cjfmt" in cmd:
            return {"success": False, "stdout": "bad format", "stderr": ""}
        return {"success": True, "stdout": "", "stderr": ""}
    monkeypatch.setattr(cjc.runner, "run_cmd", fake)
    cmd_lint([])
    out = capsys.readouterr().out
    assert "格式需要修复" in out


def test_cmd_lint_lint_issues(monkeypatch, capsys):
    def fake(cmd, cwd=None, **kw):
        if "cjfmt" in cmd:
            return {"success": True, "stdout": "", "stderr": ""}
        if "cjlint" in cmd:
            return {"success": False, "stdout": "issue found", "stderr": ""}
        return {"success": True, "stdout": "", "stderr": ""}
    monkeypatch.setattr(cjc.runner, "run_cmd", fake)
    cmd_lint([])
    out = capsys.readouterr().out
    assert "静态检查发现问题" in out
    assert "issue found" in out


def test_cmd_cov_success(monkeypatch, capsys):
    monkeypatch.setattr(cjc.runner, "run_cmd", lambda *a, **kw: {"success": True, "stdout": "", "stderr": ""})
    cmd_cov([])
    out = capsys.readouterr().out
    assert "覆盖率报告" in out


def test_cmd_cov_failure(monkeypatch, capsys):
    monkeypatch.setattr(cjc.runner, "run_cmd", lambda *a, **kw: {"success": False, "stdout": "", "stderr": "err"})
    cmd_cov([])
    out = capsys.readouterr().out
    assert "覆盖率生成失败" in out


def test_cmd_cov_custom_dir(monkeypatch, capsys):
    captured = {}
    def fake(cmd, cwd=None, **kw):
        captured["cmd"] = cmd
        return {"success": True, "stdout": "", "stderr": ""}
    monkeypatch.setattr(cjc.runner, "run_cmd", fake)
    cmd_cov(["/proj", "/custom/cov"])
    assert "/custom/cov" in captured["cmd"]
