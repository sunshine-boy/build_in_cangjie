"""tests/test_atomcode_runner.py — cjc.atomcode_runner AtomCode Skill 集成测试

覆盖 atomcode_runner.py 的核心路径:
  - get_atomcode_skill_context: Skill 上下文注入 (知识图谱 + 平台 + 速查表)
  - generate_atomcode_system_prompt: system prompt 生成
  - generate_atomcode_skill_install_cmd: 安装命令生成
  - cmd_atomcode: CLI 入口
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.atomcode_runner import (
    get_atomcode_skill_context, generate_atomcode_system_prompt,
    generate_atomcode_skill_install_cmd, cmd_atomcode,
)


# ─── get_atomcode_skill_context ──────────────────────────────────

def test_get_skill_context_structure(monkeypatch):
    monkeypatch.setattr("cjc.platform.detect_platform",
                        lambda: {"name": "linux", "arch": "x86_64", "cangjie_version": "0.1.5"})
    monkeypatch.setattr("cjc.kg_index.load_index", lambda: [])
    ctx = get_atomcode_skill_context()
    assert "skill" in ctx
    assert ctx["skill"]["name"] == "build_in_cangjie"
    assert "environment" in ctx
    assert ctx["environment"]["platform"] == "linux"
    assert "knowledge_graph" in ctx
    assert "quick_reference" in ctx


def test_get_skill_context_kg_categories(monkeypatch):
    monkeypatch.setattr("cjc.platform.detect_platform",
                        lambda: {"name": "macos", "arch": "arm64"})
    monkeypatch.setattr("cjc.kg_index.load_index", lambda: [
        {"id": "C001", "category": "compile"},
        {"id": "C002", "category": "compile"},
        {"id": "L001", "category": "link"},
    ])
    ctx = get_atomcode_skill_context()
    assert ctx["knowledge_graph"]["total_entries"] == 3
    assert ctx["knowledge_graph"]["categories"]["compile"] == 2
    assert ctx["knowledge_graph"]["categories"]["link"] == 1


def test_get_skill_context_quick_reference_has_commands(monkeypatch):
    monkeypatch.setattr("cjc.platform.detect_platform", lambda: {"name": "linux", "arch": "x86_64"})
    monkeypatch.setattr("cjc.kg_index.load_index", lambda: [])
    ctx = get_atomcode_skill_context()
    qr = ctx["quick_reference"]
    assert "init" in qr and "build" in qr
    assert "engine" in qr and "dispatch" in qr


# ─── generate_atomcode_system_prompt ──────────────────────────────

def test_generate_system_prompt_basic(monkeypatch):
    monkeypatch.setattr("cjc.platform.detect_platform", lambda: {"name": "linux", "arch": "x86_64"})
    monkeypatch.setattr("cjc.kg_index.load_index", lambda: [])
    prompt = generate_atomcode_system_prompt()
    assert isinstance(prompt, str)
    assert "build_in_cangjie" in prompt or "仓颉" in prompt


def test_generate_system_prompt_includes_context(monkeypatch):
    monkeypatch.setattr("cjc.platform.detect_platform",
                        lambda: {"name": "macos", "arch": "arm64", "cangjie_version": "0.1.5"})
    monkeypatch.setattr("cjc.kg_index.load_index", lambda: [{"id": "C001", "category": "compile"}])
    prompt = generate_atomcode_system_prompt()
    assert "macos" in prompt or "compile" in prompt


# ─── generate_atomcode_skill_install_cmd ──────────────────────────

def test_install_cmd_returns_list():
    cmds = generate_atomcode_skill_install_cmd()
    assert isinstance(cmds, list)
    assert len(cmds) > 5
    assert any("setup_atomcode.sh" in c for c in cmds)
    assert any("mkdir" in c for c in cmds)


def test_install_cmd_has_verify_step():
    cmds = generate_atomcode_skill_install_cmd()
    assert any("ls" in c and ".atomcode" in c for c in cmds)


# ─── cmd_atomcode: CLI 入口 ───────────────────────────────────────

def test_cmd_atomcode_no_args(monkeypatch, capsys):
    monkeypatch.setattr("cjc.platform.detect_platform", lambda: {"name": "linux", "arch": "x86_64"})
    monkeypatch.setattr("cjc.kg_index.load_index", lambda: [])
    cmd_atomcode([])
    out = capsys.readouterr().out
    assert len(out) > 0  # 有输出即通过


def test_cmd_atomcode_install(monkeypatch, capsys):
    cmd_atomcode(["install"])
    out = capsys.readouterr().out
    assert "setup_atomcode" in out or "install" in out.lower() or "mkdir" in out
