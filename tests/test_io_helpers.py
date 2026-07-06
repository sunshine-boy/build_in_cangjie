"""tests/test_io_helpers.py — cjc.io_helpers IO 工具测试

覆盖 io_helpers.py 的核心路径:
  - _format_size: 文件大小格式化 (五级)
  - load_yaml/save_yaml: YAML 读写
  - load_json/save_json: JSON 读写
  - save_text/load_text: 文本读写
  - atomic_append_jsonl: 原子追加 JSONL (线程安全)
  - _ctx_file_path: 上下文文件路径 (斜杠安全)
  - load_build_context/save_build_context: 构建上下文 (JSON + 旧文本回退)
"""
import os
import sys
import json
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.io_helpers import (
    _format_size, load_yaml, save_yaml, load_json, save_json,
    save_text, load_text, atomic_append_jsonl, _ctx_file_path,
    load_build_context, save_build_context,
)


# ─── _format_size: 五级格式化 ────────────────────────────────────

def test_format_size_bytes():
    assert _format_size(500) == "500.0 B"


def test_format_size_kb():
    assert _format_size(1024) == "1.0 KB"


def test_format_size_mb():
    assert _format_size(1024 * 1024) == "1.0 MB"


def test_format_size_gb():
    assert _format_size(1024 ** 3) == "1.0 GB"


def test_format_size_tb():
    assert _format_size(1024 ** 4) == "1.0 TB"


def test_format_size_zero():
    assert _format_size(0) == "0.0 B"


# ─── YAML 读写 ───────────────────────────────────────────────────

def test_save_load_yaml(tmp_path):
    p = tmp_path / "t.yaml"
    data = {"k": "v", "n": 42, "list": [1, 2, 3]}
    save_yaml(str(p), data)
    assert load_yaml(str(p)) == data


def test_save_yaml_creates_parent(tmp_path):
    p = tmp_path / "sub" / "t.yaml"
    save_yaml(str(p), {"x": 1})
    assert p.exists()


# ─── JSON 读写 ───────────────────────────────────────────────────

def test_save_load_json(tmp_path):
    p = tmp_path / "t.json"
    data = {"k": "v", "n": 42}
    save_json(str(p), data)
    assert load_json(str(p)) == data


def test_save_json_unicode(tmp_path):
    p = tmp_path / "t.json"
    save_json(str(p), {"msg": "中文测试"})
    assert load_json(str(p))["msg"] == "中文测试"


# ─── 文本读写 ────────────────────────────────────────────────────

def test_save_load_text(tmp_path):
    p = tmp_path / "t.txt"
    save_text(str(p), "hello\nworld")
    assert load_text(str(p)) == "hello\nworld"


def test_save_text_creates_parent(tmp_path):
    p = tmp_path / "a" / "b" / "t.txt"
    save_text(str(p), "x")
    assert p.exists()


# ─── atomic_append_jsonl: 原子追加 ───────────────────────────────

def test_atomic_append_jsonl_creates(tmp_path):
    p = tmp_path / "log.jsonl"
    atomic_append_jsonl(str(p), '{"event":"a"}')
    atomic_append_jsonl(str(p), '{"event":"b"}')
    lines = p.read_text().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["event"] == "a"
    assert json.loads(lines[1])["event"] == "b"


def test_atomic_append_jsonl_thread_safe(tmp_path):
    """多线程并发追加不交错损坏"""
    import threading
    p = tmp_path / "concurrent.jsonl"
    def writer(n):
        for i in range(20):
            atomic_append_jsonl(str(p), json.dumps({"thread": n, "i": i}))
    threads = [threading.Thread(target=writer, args=(n,)) for n in range(5)]
    for t in threads: t.start()
    for t in threads: t.join()
    lines = p.read_text().splitlines()
    assert len(lines) == 100  # 5 threads * 20
    # 每行都能被 json.loads 解析 (无交错损坏)
    for ln in lines:
        json.loads(ln)


# ─── _ctx_file_path: 上下文文件路径 ──────────────────────────────

def test_ctx_file_path_slash_safety():
    p = _ctx_file_path("github/foo", "1.0.0")
    assert "github-foo" in p
    assert "/" not in p.split(".build-context-")[-1].rsplit("-", 1)[0]


def test_ctx_file_path_format():
    p = _ctx_file_path("proj", "0.1.0")
    assert p.endswith(".build-context-proj-0.1.0")


# ─── load_build_context / save_build_context ─────────────────────

def test_save_load_build_context_roundtrip(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.config.BUILD_CONTEXT_DIR", str(tmp_path))
    monkeypatch.setattr("cjc.io_helpers.BUILD_CONTEXT_DIR", str(tmp_path))
    save_build_context("t/proj", "1.0.0", step="build", status="ok")
    ctx = load_build_context("t/proj", "1.0.0")
    assert ctx["PROJECT"] == "t/proj"
    assert ctx["VERSION"] == "1.0.0"
    assert ctx["step"] == "build"
    assert ctx["status"] == "ok"


def test_load_build_context_missing_returns_empty(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.config.BUILD_CONTEXT_DIR", str(tmp_path))
    monkeypatch.setattr("cjc.io_helpers.BUILD_CONTEXT_DIR", str(tmp_path))
    assert load_build_context("no/such", "0.0.0") == {}


def test_load_build_context_legacy_text_format(monkeypatch, tmp_path):
    """旧 key=value 文本格式回退兼容"""
    monkeypatch.setattr("cjc.config.BUILD_CONTEXT_DIR", str(tmp_path))
    monkeypatch.setattr("cjc.io_helpers.BUILD_CONTEXT_DIR", str(tmp_path))
    # 直接写旧格式文件
    from cjc.io_helpers import _ctx_file_path
    p = _ctx_file_path("legacy", "1.0")
    with open(p, "w", encoding="utf-8") as f:
        f.write("PROJECT=legacy\nVERSION=1.0\nstep=build\n")
    ctx = load_build_context("legacy", "1.0")
    assert ctx["PROJECT"] == "legacy"
    assert ctx["VERSION"] == "1.0"
    assert ctx["step"] == "build"
