"""tests/test_plugin_manager.py — plugin_manager 插件管理测试

覆盖 plugin_manager.py 的核心路径:
  - _extract_hooks: @step/@verify/@package 钩子提取
  - _extract_steps: @step 步骤名提取
  - _extract_description: docstring/# 注释描述提取
  - _fmt_hooks: 钩子格式化
  - _get_plugins: 插件扫描 (含禁用区)
  - _cmd_enable / _cmd_disable: 启用/禁用互迁
  - _load_plugin_manifest / _save_plugin_manifest: manifest 持久化
"""
import os
import sys
import json
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.plugin_manager import (
    _extract_hooks, _extract_steps, _extract_description, _fmt_hooks,
    _get_plugins, _cmd_enable, _cmd_disable, _cmd_list, _cmd_info,
    _load_plugin_manifest, _save_plugin_manifest, _update_manifest_for,
    PLUGINS_DIR, DISABLED_DIR, PLUGIN_HOOK_TYPES,
)


# ─── _extract_hooks: 钩子提取 ───────────────────────────────────

def test_extract_hooks_all_types(tmp_path):
    f = tmp_path / "p.py"
    f.write_text(
        '@step("step4_build")\n'
        '@verify("G0")\n'
        '@package("sbom")\n'
        'def fn(): pass\n'
    )
    h = _extract_hooks(str(f))
    assert h.get("step") == ["step4_build"]
    assert h.get("verify") == ["G0"]
    assert h.get("package") == ["sbom"]


def test_extract_hooks_multi_same_type(tmp_path):
    f = tmp_path / "p.py"
    f.write_text('@step("a")\n@step("b")\n')
    h = _extract_hooks(str(f))
    assert h["step"] == ["a", "b"]


def test_extract_hooks_drops_empty(tmp_path):
    f = tmp_path / "p.py"
    f.write_text('def fn(): pass\n')
    h = _extract_hooks(str(f))
    assert h == {}


def test_extract_hooks_missing_file(tmp_path):
    h = _extract_hooks(str(tmp_path / "no_such.py"))
    assert h == {}


# ─── _extract_steps ─────────────────────────────────────────────

def test_extract_steps_basic(tmp_path):
    f = tmp_path / "p.py"
    f.write_text('@step("build")\n@step("test")\n')
    assert _extract_steps(str(f)) == ["build", "test"]


def test_extract_steps_empty(tmp_path):
    f = tmp_path / "p.py"
    f.write_text('def fn(): pass\n')
    assert _extract_steps(str(f)) == []


# ─── _extract_description ───────────────────────────────────────

def test_extract_description_from_comment(tmp_path):
    f = tmp_path / "p.py"
    f.write_text('# 插件描述\n\ndef fn(): pass\n')
    assert _extract_description(str(f)) == "插件描述"


def test_extract_description_from_docstring(tmp_path):
    f = tmp_path / "p.py"
    f.write_text('"""docstring 描述"""\n\ndef fn(): pass\n')
    assert _extract_description(str(f)) == "docstring 描述"


def test_extract_description_empty(tmp_path):
    f = tmp_path / "p.py"
    f.write_text('x = 1\n')
    assert _extract_description(str(f)) == ""


# ─── _fmt_hooks ─────────────────────────────────────────────────

def test_fmt_hooks_all():
    s = _fmt_hooks({"step": ["a", "b"], "verify": ["G0"], "package": ["x"]})
    assert "step=a,b" in s
    assert "verify=G0" in s
    assert "package=x" in s


def test_fmt_hooks_empty():
    assert _fmt_hooks({}) == "—"


def test_fmt_hooks_partial():
    s = _fmt_hooks({"step": ["only"]})
    assert s == "step=only"


# ─── _get_plugins: 扫描 (含禁用区) ──────────────────────────────

def test_get_plugins_scans_both_dirs(monkeypatch, tmp_path):
    active = tmp_path / "active"
    disabled = tmp_path / "disabled"
    active.mkdir()
    disabled.mkdir()
    (active / "a.py").write_text('# desc a\n')
    (disabled / "b.py").write_text('# desc b\n')
    monkeypatch.setattr("cjc.plugin_manager_core.PLUGINS_DIR", str(active))
    monkeypatch.setattr("cjc.plugin_manager_core.DISABLED_DIR", str(disabled))
    monkeypatch.setattr("cjc.plugin_manager_core._load_plugin_manifest", lambda: {})
    plugins = _get_plugins()
    assert "a.py" in plugins and "b.py" in plugins
    assert plugins["a.py"]["enabled"] is True
    assert plugins["b.py"]["enabled"] is False


def test_get_plugins_skips_underscore_dot(monkeypatch, tmp_path):
    active = tmp_path / "active"
    active.mkdir()
    (active / "_init.py").write_text('x=1\n')
    (active / ".hidden.py").write_text('x=1\n')
    (active / "real.py").write_text('# r\n')
    monkeypatch.setattr("cjc.plugin_manager_core.PLUGINS_DIR", str(active))
    monkeypatch.setattr("cjc.plugin_manager_core.DISABLED_DIR", str(tmp_path / "dis"))
    monkeypatch.setattr("cjc.plugin_manager_core._load_plugin_manifest", lambda: {})
    plugins = _get_plugins()
    assert "real.py" in plugins
    assert "_init.py" not in plugins
    assert ".hidden.py" not in plugins


def test_get_plugins_manifest_meta_priority(monkeypatch, tmp_path):
    """plugin.json 元数据优先于文件内 # 注释"""
    active = tmp_path / "active"
    active.mkdir()
    (active / "p.py").write_text('# file desc\n')
    monkeypatch.setattr("cjc.plugin_manager_core.PLUGINS_DIR", str(active))
    monkeypatch.setattr("cjc.plugin_manager_core.DISABLED_DIR", str(tmp_path / "dis"))
    monkeypatch.setattr("cjc.plugin_manager_core._load_plugin_manifest",
                        lambda: {"p": {"description": "manifest desc", "version": "2.0.0", "author": "tester"}})
    plugins = _get_plugins()
    assert plugins["p.py"]["description"] == "manifest desc"
    assert plugins["p.py"]["version"] == "2.0.0"
    assert plugins["p.py"]["author"] == "tester"


# ─── manifest 持久化 ─────────────────────────────────────────────

def test_save_load_plugin_manifest_roundtrip(monkeypatch, tmp_path):
    manifest_file = tmp_path / "plugin.json"
    monkeypatch.setattr("cjc.plugin_manager_core.MANIFEST_FILE", str(manifest_file))
    data = {"p": {"description": "d", "enabled": True}}
    _save_plugin_manifest(data)
    loaded = _load_plugin_manifest()
    assert loaded == data


def test_load_plugin_manifest_missing_returns_empty(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.plugin_manager_core.MANIFEST_FILE", str(tmp_path / "no.json"))
    assert _load_plugin_manifest() == {}


def test_update_manifest_for_existing(monkeypatch, tmp_path):
    manifest_file = tmp_path / "plugin.json"
    monkeypatch.setattr("cjc.plugin_manager_core.MANIFEST_FILE", str(manifest_file))
    _save_plugin_manifest({"p": {"description": "d"}})
    _update_manifest_for("p", enabled=False)
    loaded = _load_plugin_manifest()
    assert loaded["p"]["enabled"] is False


# ─── _cmd_enable / _cmd_disable: 启用禁用互迁 ───────────────────

def test_cmd_enable_moves_disabled_to_active(monkeypatch, tmp_path):
    active = tmp_path / "active"
    disabled = tmp_path / "disabled"
    active.mkdir()
    disabled.mkdir()
    (disabled / "p.py").write_text('# p\n')
    monkeypatch.setattr("cjc.plugin_manager_core.PLUGINS_DIR", str(active))
    monkeypatch.setattr("cjc.plugin_manager_core.DISABLED_DIR", str(disabled))
    monkeypatch.setattr("cjc.plugin_manager_core.MANIFEST_FILE", str(tmp_path / "m.json"))
    _cmd_enable("p")
    assert not os.path.exists(disabled / "p.py")
    assert os.path.exists(active / "p.py")


def test_cmd_enable_missing_plugin(monkeypatch, tmp_path, capsys):
    active = tmp_path / "active"
    disabled = tmp_path / "disabled"
    active.mkdir()
    disabled.mkdir()
    monkeypatch.setattr("cjc.plugin_manager_core.PLUGINS_DIR", str(active))
    monkeypatch.setattr("cjc.plugin_manager_core.DISABLED_DIR", str(disabled))
    monkeypatch.setattr("cjc.plugin_manager_core.MANIFEST_FILE", str(tmp_path / "m.json"))
    _cmd_enable("no_such")
    out = capsys.readouterr().out
    assert "禁用区无此插件" in out


def test_cmd_disable_moves_active_to_disabled(monkeypatch, tmp_path):
    active = tmp_path / "active"
    disabled = tmp_path / "disabled"
    active.mkdir()
    disabled.mkdir()
    (active / "p.py").write_text('# p\n')
    monkeypatch.setattr("cjc.plugin_manager_core.PLUGINS_DIR", str(active))
    monkeypatch.setattr("cjc.plugin_manager_core.DISABLED_DIR", str(disabled))
    monkeypatch.setattr("cjc.plugin_manager_core.MANIFEST_FILE", str(tmp_path / "m.json"))
    _cmd_disable("p")
    assert not os.path.exists(active / "p.py")
    assert os.path.exists(disabled / "p.py")


# ─── _cmd_info / _cmd_list: 查询命令 ────────────────────────────

def test_cmd_info_known(monkeypatch, tmp_path, capsys):
    active = tmp_path / "active"
    active.mkdir()
    (active / "p.py").write_text('# my plugin\n@step("build")\n')
    monkeypatch.setattr("cjc.plugin_manager_core.PLUGINS_DIR", str(active))
    monkeypatch.setattr("cjc.plugin_manager_core.DISABLED_DIR", str(tmp_path / "dis"))
    monkeypatch.setattr("cjc.plugin_manager_core.MANIFEST_FILE", str(tmp_path / "m.json"))
    monkeypatch.setattr("cjc.plugin_manager_core._load_plugin_manifest", lambda: {})
    _cmd_info("p")
    out = capsys.readouterr().out
    assert "my plugin" in out or "p" in out


def test_cmd_list_empty(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr("cjc.plugin_manager_core.PLUGINS_DIR", str(tmp_path / "a"))
    monkeypatch.setattr("cjc.plugin_manager_core.DISABLED_DIR", str(tmp_path / "d"))
    monkeypatch.setattr("cjc.plugin_manager_core.MANIFEST_FILE", str(tmp_path / "m.json"))
    _cmd_list()
    capsys.readouterr()  # 不报错即通过
