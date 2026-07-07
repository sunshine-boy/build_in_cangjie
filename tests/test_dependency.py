"""tests/test_dependency.py — cjc.dependency 依赖管理测试

覆盖 dependency.py 的核心路径:
  - cmd_resolve_deps: CLI 入口 (无参退出/--install/无cjpm.toml/依赖满足/未解析/安装)
全 mock run_cmd
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.dependency import cmd_resolve_deps
import cjc.dependency


def test_cmd_resolve_deps_no_args_exits():
    import pytest
    with pytest.raises(SystemExit):
        cmd_resolve_deps([])


def test_cmd_resolve_deps_no_cjpm_toml(tmp_path, capsys):
    cmd_resolve_deps([str(tmp_path)])
    out = capsys.readouterr().out
    assert "未找到 cjpm.toml" in out


def test_cmd_resolve_deps_all_satisfied(tmp_path, monkeypatch, capsys):
    (tmp_path / "cjpm.toml").write_text("name = \"x\"\n")
    monkeypatch.setattr("cjc.dependency.run_cmd", lambda *a, **kw: {"success": True, "stdout": "", "stderr": ""})
    cmd_resolve_deps([str(tmp_path)])
    out = capsys.readouterr().out
    assert "所有依赖已满足" in out


def test_cmd_resolve_deps_not_satisfied_show_tree(tmp_path, monkeypatch, capsys):
    (tmp_path / "cjpm.toml").write_text("name = \"x\"\n")
    def fake(cmd, cwd=None, **kw):
        if "cjpm check" in cmd:
            return {"success": False, "stdout": "", "stderr": ""}
        if "cjpm tree" in cmd:
            return {"success": True, "stdout": "dep tree here", "stderr": ""}
        return {"success": True, "stdout": "", "stderr": ""}
    monkeypatch.setattr("cjc.dependency.run_cmd", fake)
    cmd_resolve_deps([str(tmp_path)])
    out = capsys.readouterr().out
    assert "依赖未完全解析" in out
    assert "dep tree here" in out
    assert "--install" in out


def test_cmd_resolve_deps_install_success(tmp_path, monkeypatch, capsys):
    (tmp_path / "cjpm.toml").write_text("name = \"x\"\n")
    def fake(cmd, cwd=None, **kw):
        if "cjpm check" in cmd:
            return {"success": False, "stdout": "", "stderr": ""}
        if "cjpm update" in cmd:
            return {"success": True, "stdout": "", "stderr": ""}
        return {"success": True, "stdout": "", "stderr": ""}
    monkeypatch.setattr("cjc.dependency.run_cmd", fake)
    cmd_resolve_deps(["--install", str(tmp_path)])
    out = capsys.readouterr().out
    assert "依赖安装完成" in out


def test_cmd_resolve_deps_install_failure(tmp_path, monkeypatch, capsys):
    (tmp_path / "cjpm.toml").write_text("name = \"x\"\n")
    def fake(cmd, cwd=None, **kw):
        if "cjpm check" in cmd:
            return {"success": False, "stdout": "", "stderr": ""}
        if "cjpm update" in cmd:
            return {"success": False, "stdout": "", "stderr": "update err"}
        return {"success": True, "stdout": "", "stderr": ""}
    monkeypatch.setattr("cjc.dependency.run_cmd", fake)
    cmd_resolve_deps(["--install", str(tmp_path)])
    out = capsys.readouterr().out
    assert "依赖安装失败" in out
    assert "update err" in out


def test_cmd_resolve_deps_install_flag_strips_arg(tmp_path, monkeypatch, capsys):
    """--install 后 args 正确下移"""
    (tmp_path / "cjpm.toml").write_text("name = \"x\"\n")
    captured = {"cwd": None}
    def fake(cmd, cwd=None, **kw):
        captured["cwd"] = cwd
        return {"success": True, "stdout": "", "stderr": ""}
    monkeypatch.setattr("cjc.dependency.run_cmd", fake)
    cmd_resolve_deps(["--install", str(tmp_path)])
    assert captured["cwd"] == str(tmp_path)
