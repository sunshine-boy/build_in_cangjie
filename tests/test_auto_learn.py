"""tests/test_auto_learn.py — auto_learn 自动学习闭环测试

覆盖 auto_learn.py 的核心路径:
  - _miss_dir: miss 目录路径 (含斜杠安全替换)
  - record_miss / has_miss: miss 记录写入与检测
  - _extract_keywords: 错误关键词提取 (多策略)
  - _summarize_error: 错误摘要生成 (截断/前缀清理)
  - _next_draft_id: DRAFT-xxx ID 递增
  - _build_draft_md: 草稿 MD 生成 (含/不含补丁)
  - _cleanup_miss: miss 清理
  - cmd_auto_learn: CLI 入口分流
"""
import os
import sys
import re

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.auto_learn import (
    _miss_dir, record_miss, has_miss, finalize_draft,
    _extract_keywords, _summarize_error, _next_draft_id, _build_draft_md,
    _cleanup_miss, cmd_auto_learn, _AUTO_LEARN_DIR,
)
from cjc.io_helpers import load_json


# ─── _miss_dir: 路径构造 + 斜杠安全 ─────────────────────────────

def test_miss_dir_path():
    """miss 目录位于 .auto-learn/<project>/<version>/"""
    p = _miss_dir("t/test4cj", "1.0.0")
    assert p.endswith(os.path.join(".auto-learn", "t-test4cj", "1.0.0"))


def test_miss_dir_slash_safety():
    """project_id 含 / 时替换为 - 防目录穿越"""
    p = _miss_dir("a/b/c", "0.1.0")
    assert "a-b-c" in p
    assert "/" not in p.split(".auto-learn")[-1].lstrip(os.sep).split(os.sep)[0]


# ─── record_miss / has_miss: 记录写入与检测 ─────────────────────

def test_record_miss_writes_json(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.auto_learn_core._AUTO_LEARN_DIR", str(tmp_path / ".al"))
    monkeypatch.setattr("cjc.auto_learn_core._miss_dir",
                        lambda pid, v: os.path.join(tmp_path / ".al", pid.replace("/", "-"), v))
    record_miss("error: type mismatch", "t/proj", "1.0.0")
    assert has_miss("t/proj", "1.0.0")


def test_record_miss_truncates_long_error(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.auto_learn_core._miss_dir",
                        lambda pid, v: os.path.join(tmp_path / ".al", pid.replace("/", "-"), v))
    long_err = "x" * 5000
    record_miss(long_err, "p", "0.1.0")
    miss_file = os.path.join(tmp_path / ".al", "p", "0.1.0", "miss.json")
    data = load_json(miss_file)
    assert len(data["error_msg"]) <= 3000
    assert data["status"] == "pending"


def test_has_miss_false_when_absent(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.auto_learn_core._miss_dir",
                        lambda pid, v: os.path.join(tmp_path / ".al", pid.replace("/", "-"), v))
    assert not has_miss("no/such", "0.0.0")


# ─── _extract_keywords: 多策略提取 ──────────────────────────────

def test_extract_keywords_error_codes():
    """提取 C001/E001/W002 类错误编号"""
    k = _extract_keywords("error C001: type mismatch in \"foo\"")
    assert "c001" in k


def test_extract_keywords_quoted_ident():
    k = _extract_keywords('unknown symbol "bar_fn" at line 3')
    assert "bar_fn" in k


def test_extract_keywords_file_ext():
    k = _extract_keywords("cannot open main.cj")
    assert "cj" in k


def test_extract_keywords_fallback():
    """无任何可识模式时回退 compile_error"""
    k = _extract_keywords("???")
    assert k == ["compile_error"]


def test_extract_keywords_dedu_and_limit():
    """去重 + 限 20"""
    msg = " ".join(['"sym%d"' % i for i in range(30)])
    k = _extract_keywords(msg)
    assert len(k) <= 20
    assert len(k) == len(set(k))


# ─── _summarize_error: 摘要生成 ─────────────────────────────────

def test_summarize_error_strips_path_prefix():
    s = _summarize_error("/path/to/file.cj:42: type mismatch")
    assert s == "type mismatch"


def test_summarize_error_strips_error_prefix():
    s = _summarize_error("Error: something failed")
    assert s == "something failed"


def test_summarize_error_short_passthrough():
    s = _summarize_error("short msg")
    assert s == "short msg"


def test_summarize_error_truncates_long():
    s = _summarize_error("a " * 60, max_len=40)
    assert s.endswith("...")
    assert len(s) <= 44  # 截断 + ...


# ─── _next_draft_id: DRAFT-xxx 递增 ─────────────────────────────

def test_next_draft_id_empty_dir(tmp_path):
    assert _next_draft_id(str(tmp_path)) == "DRAFT-001"


def test_next_draft_id_increments(tmp_path):
    for n in ["DRAFT-001.kv", "DRAFT-003.kv", "DRAFT-002.kv"]:
        open(os.path.join(tmp_path, n), "w").close()
    assert _next_draft_id(str(tmp_path)) == "DRAFT-004"


def test_next_draft_id_ignores_non_matching(tmp_path):
    open(os.path.join(tmp_path, "DRAFT-abc.kv"), "w").close()
    open(os.path.join(tmp_path, "readme.md"), "w").close()
    assert _next_draft_id(str(tmp_path)) == "DRAFT-001"


# ─── _build_draft_md: 草稿生成 ──────────────────────────────────

def test_build_draft_md_with_patch():
    md = _build_draft_md("DRAFT-001", "type mismatch", "err msg", "diff content",
                         "t/proj", "1.0.0")
    assert "# DRAFT-001: type mismatch" in md
    assert "## 错误特征" in md
    assert "```diff" in md
    assert "diff content" in md
    assert "t/proj" in md
    assert "1.0.0" in md


def test_build_draft_md_without_patch():
    md = _build_draft_md("DRAFT-002", "title", "err", "", "p", "v")
    assert "修复已应用于" in md
    assert "```diff" not in md


def test_build_draft_md_without_error_msg():
    md = _build_draft_md("D", "t", "", "patch", "p", "v")
    assert "未获取到完整错误消息" in md


# ─── _cleanup_miss: 清理 ────────────────────────────────────────

def test_cleanup_miss_removes_dir(tmp_path):
    miss_dir = os.path.join(tmp_path, "miss")
    os.makedirs(miss_dir, exist_ok=True)
    with open(os.path.join(miss_dir, "miss.json"), "w") as f:
        f.write("{}")
    _cleanup_miss(miss_dir)
    assert not os.path.exists(miss_dir)


def test_cleanup_miss_idempotent(tmp_path):
    """目录不存在时不报错"""
    _cleanup_miss(os.path.join(tmp_path, "no_such"))


def test_cleanup_miss_keeps_other_files(tmp_path):
    """miss 目录含其他文件时保留目录 (os.rmdir 仅删空目录)"""
    miss_dir = os.path.join(tmp_path, "miss2")
    os.makedirs(miss_dir, exist_ok=True)
    with open(os.path.join(miss_dir, "miss.json"), "w") as f:
        f.write("{}")
    with open(os.path.join(miss_dir, "other.txt"), "w") as f:
        f.write("keep")
    _cleanup_miss(miss_dir)
    assert os.path.exists(miss_dir)
    assert not os.path.exists(os.path.join(miss_dir, "miss.json"))
    assert os.path.exists(os.path.join(miss_dir, "other.txt"))


# ─── cmd_auto_learn: CLI 入口分流 ───────────────────────────────

def test_cmd_auto_learn_no_args_prints(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.auto_learn_core._AUTO_LEARN_DIR", str(tmp_path / ".al"))
    monkeypatch.setattr("cjc.auto_learn_core._miss_dir",
                        lambda pid, v: os.path.join(tmp_path / ".al", pid.replace("/", "-"), v))
    cmd_auto_learn([])
    out = capsys.readouterr().out
    assert "自动学习" in out


def test_cmd_auto_learn_list(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.auto_learn_core._AUTO_LEARN_DIR", str(tmp_path / ".al"))
    monkeypatch.setattr("cjc.auto_learn_core._miss_dir",
                        lambda pid, v: os.path.join(tmp_path / ".al", pid.replace("/", "-"), v))
    cmd_auto_learn(["list"])
    capsys.readouterr()  # 不报错即通过


def test_cmd_auto_learn_drafts(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.auto_learn_core._AUTO_LEARN_DIR", str(tmp_path / ".al"))
    monkeypatch.setattr("cjc.auto_learn_core._miss_dir",
                        lambda pid, v: os.path.join(tmp_path / ".al", pid.replace("/", "-"), v))
    cmd_auto_learn(["drafts"])
    capsys.readouterr()


def test_cmd_auto_learn_unknown_subcmd(capsys):
    cmd_auto_learn(["unknown"])
    out = capsys.readouterr().out
    assert "未知子命令" in out
