"""tests/test_pre_scan.py — cjc.pre_scan 预构建风险扫描测试

覆盖 pre_scan.py 的核心路径:
  - _load_rules: 规则加载 (文件存在/缺失回退默认)
  - _default_rules: 默认8规则结构
  - check_cj_version/check_cjpm_deps/check_ffi_libs等: 各检查函数
  - run_pre_scan: 完整预扫描 (聚合结果)
  - cmd_pre_scan: CLI 入口
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.pre_scan import (
    _load_rules, _default_rules, run_pre_scan, cmd_pre_scan,
    check_cj_version, check_cjpm_deps, check_ffi_libs, check_stdx_version,
    check_cross_compile, check_macos_dylib, check_windows_path, check_harmonyos,
)
import cjc.pre_scan


# ─── _default_rules / _load_rules ─────────────────────────────────

def test_default_rules_count():
    rules = _default_rules()
    assert len(rules) == 8


def test_default_rules_structure():
    rules = _default_rules()
    for r in rules:
        assert "id" in r and "name" in r and "category" in r
        assert "severity" in r and "check" in r and "message" in r
        assert r["severity"] in ("error", "warning")


def test_default_rules_categories():
    rules = _default_rules()
    cats = {r["category"] for r in rules}
    assert "version" in cats and "dependency" in cats and "ffi" in cats
    assert "platform" in cats


def test_load_rules_fallback_to_default(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "no_graph"))
    monkeypatch.setattr("cjc.pre_scan.GRAPH_DIR", str(tmp_path / "no_graph"))
    rules = _load_rules()
    assert len(rules) == 8  # 回退默认


def test_load_rules_from_file(monkeypatch, tmp_path):
    import yaml
    graph = tmp_path / "graph"
    graph.mkdir()
    custom = [{"id": "x", "name": "X", "category": "test", "severity": "warning", "check": "check_harmonyos", "message": "m"}]
    (graph / "pre-scan-rules.yaml").write_text(yaml.dump({"rules": custom}))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(graph))
    monkeypatch.setattr("cjc.pre_scan.GRAPH_DIR", str(graph))
    rules = _load_rules()
    assert len(rules) == 1 and rules[0]["id"] == "x"


# ─── 各 check_* 函数 ──────────────────────────────────────────────

def test_check_cj_version_available(monkeypatch):
    monkeypatch.setattr(cjc.pre_scan, "run_cmd",
                        lambda *a, **kw: {"success": True, "stdout": "cjc 0.1.5", "stderr": ""})
    r = check_cj_version({})
    assert r["status"] == "ok"
    assert "cjc" in r["message"] or "0.1.5" in r["message"]


def test_check_cj_version_unavailable(monkeypatch):
    monkeypatch.setattr(cjc.pre_scan, "run_cmd",
                        lambda *a, **kw: {"success": False, "stdout": "", "stderr": "err"})
    r = check_cj_version({})
    assert r["status"] == "error"


def test_check_cjpm_deps_found(monkeypatch, tmp_path):
    (tmp_path / "cjpm.toml").write_text("name='x'\n")
    monkeypatch.setattr(cjc.pre_scan, "run_cmd",
                        lambda *a, **kw: {"success": True, "stdout": "", "stderr": ""})
    monkeypatch.chdir(tmp_path)
    r = check_cjpm_deps({}, str(tmp_path))
    assert r["status"] == "ok"


def test_check_cjpm_deps_not_found(monkeypatch, tmp_path):
    monkeypatch.setattr(cjc.pre_scan, "run_cmd",
                        lambda *a, **kw: {"success": False, "stdout": "", "stderr": ""})
    r = check_cjpm_deps({}, str(tmp_path / "no_such"))
    assert r["status"] == "warning"


def test_check_ffi_libs_always_ok():
    assert check_ffi_libs({})["status"] == "ok"


def test_check_stdx_version_always_ok():
    assert check_stdx_version({})["status"] == "ok"


def test_check_cross_compile_returns_platform():
    r = check_cross_compile({})
    assert r["status"] == "ok"
    assert sys.platform in r["message"]


def test_check_macos_dylib():
    r = check_macos_dylib({})
    if sys.platform == "darwin":
        assert r["status"] == "warning"
        assert "quarantine" in r["message"]
    else:
        assert r["status"] == "ok"


def test_check_windows_path():
    r = check_windows_path({})
    if sys.platform == "win32":
        assert r["status"] == "warning"
    else:
        assert r["status"] == "ok"


def test_check_harmonyos_always_ok():
    assert check_harmonyos({})["status"] == "ok"


# ─── run_pre_scan ─────────────────────────────────────────────────

def test_run_pre_scan_aggregates(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "no_g"))
    monkeypatch.setattr("cjc.pre_scan.GRAPH_DIR", str(tmp_path / "no_g"))
    monkeypatch.setattr(cjc.pre_scan, "run_cmd",
                        lambda *a, **kw: {"success": True, "stdout": "cjc 0.1", "stderr": ""})
    results = run_pre_scan("t/p", "1.0", None, {}, None)
    # macos dylib/windows 在非对应平台是 ok 不入结果, 仅 error/warning 入结果
    assert isinstance(results, list)


def test_run_pre_scan_filters_ok(monkeypatch, tmp_path):
    """status=ok 的检查不入结果"""
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "no_g"))
    monkeypatch.setattr("cjc.pre_scan.GRAPH_DIR", str(tmp_path / "no_g"))
    monkeypatch.setattr(cjc.pre_scan, "run_cmd",
                        lambda *a, **kw: {"success": True, "stdout": "cjc", "stderr": ""})
    results = run_pre_scan("p", "v", None, {}, None)
    for r in results:
        assert r["severity"] in ("error", "warning")


# ─── cmd_pre_scan ─────────────────────────────────────────────────

def test_cmd_pre_scan_no_args_exits():
    import pytest
    with pytest.raises(SystemExit):
        cmd_pre_scan([])


def test_cmd_pre_scan_runs(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "no_g"))
    monkeypatch.setattr("cjc.pre_scan.GRAPH_DIR", str(tmp_path / "no_g"))
    monkeypatch.setattr(cjc.pre_scan, "run_cmd",
                        lambda *a, **kw: {"success": True, "stdout": "cjc", "stderr": ""})
    cmd_pre_scan(["t/proj"])
    out = capsys.readouterr().out
    assert "预构建风险扫描" in out
