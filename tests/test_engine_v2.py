"""tests/test_engine_v2.py — cjc.engine_v2 增强版引擎测试

覆盖 engine_v2.py 的核心路径:
  - cmd_engine_v2: CLI 入口 (无参退出/交互模式/普通匹配/--no-rag)
注: match_error_v2 五阶段匹配逻辑由 test_engine.py / test_corpus_rag.py 覆盖,
本文件聚焦 CLI 入口分流与参数解析
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.engine_v2 import cmd_engine_v2
import cjc.engine_v2


def test_cmd_engine_v2_no_args_exits():
    import pytest
    with pytest.raises(SystemExit):
        cmd_engine_v2([])


def test_cmd_engine_v2_match_error(monkeypatch, capsys):
    monkeypatch.setattr("cjc.engine_v2.match_error_v2",
                        lambda msg, enable_rag=True: [{"id": "C001", "title": "type mismatch", "score": 0.95}])
    cmd_engine_v2(["type", "mismatch"])
    out = capsys.readouterr().out
    assert "错误匹配引擎 v2" in out
    assert "C001" in out
    assert "type mismatch" in out


def test_cmd_engine_v2_no_rag_flag(monkeypatch, capsys):
    captured = {"enable_rag": None}
    def fake(msg, enable_rag=True):
        captured["enable_rag"] = enable_rag
        return []
    monkeypatch.setattr("cjc.engine_v2.match_error_v2", fake)
    cmd_engine_v2(["err", "--no-rag"])
    assert captured["enable_rag"] is False


def test_cmd_engine_v2_rag_default_on(monkeypatch, capsys):
    captured = {"enable_rag": None}
    def fake(msg, enable_rag=True):
        captured["enable_rag"] = enable_rag
        return []
    monkeypatch.setattr("cjc.engine_v2.match_error_v2", fake)
    cmd_engine_v2(["err"])
    assert captured["enable_rag"] is True


def test_cmd_engine_v2_no_match_warns(monkeypatch, capsys):
    monkeypatch.setattr("cjc.engine_v2.match_error_v2",
                        lambda msg, enable_rag=True: [])
    cmd_engine_v2(["unknown error"])
    out = capsys.readouterr().out
    assert "未找到匹配项" in out
    assert "corpus sync" in out  # RAG 提示


def test_cmd_engine_v2_interactive_mode(monkeypatch, capsys):
    """-i / --interactive 触发交互模式"""
    monkeypatch.setattr("cjc.engine_v2._interactive_engine", lambda enable_rag: print("交互模式启动"))
    cmd_engine_v2(["-i"])
    out = capsys.readouterr().out
    assert "交互模式启动" in out


def test_cmd_engine_v2_interactive_long_flag(monkeypatch, capsys):
    monkeypatch.setattr("cjc.engine_v2._interactive_engine", lambda enable_rag: print("交互模式启动"))
    cmd_engine_v2(["--interactive"])
    out = capsys.readouterr().out
    assert "交互模式启动" in out


def test_cmd_engine_v2_multi_error_parts(monkeypatch, capsys):
    """多参数 error_parts 拼接"""
    captured = {"msg": None}
    def fake(msg, enable_rag=True):
        captured["msg"] = msg
        return [{"id": "X", "title": "t", "score": 1.0}]
    monkeypatch.setattr("cjc.engine_v2.match_error_v2", fake)
    cmd_engine_v2(["type", "mismatch", "in", "foo"])
    assert captured["msg"] == "type mismatch in foo"


def test_cmd_engine_v2_shows_rag_source(monkeypatch, capsys):
    """匹配项含 rag_source → 显示 CangjieCorpus 来源"""
    monkeypatch.setattr("cjc.engine_v2.match_error_v2",
                        lambda msg, enable_rag=True: [{"id": "R1", "title": "doc", "score": 0.8, "rag_source": "corpus.md"}])
    cmd_engine_v2(["err"])
    out = capsys.readouterr().out
    assert "CangjieCorpus" in out
    assert "corpus.md" in out


def test_cmd_engine_v2_shows_root_cause_and_solution(monkeypatch, capsys):
    monkeypatch.setattr("cjc.engine_v2.match_error_v2",
                        lambda msg, enable_rag=True: [{"id": "C1", "title": "t", "score": 0.9,
                                                        "root_cause": "root here", "solution": "sol here", "command": "cjc fix"}])
    cmd_engine_v2(["err"])
    out = capsys.readouterr().out
    assert "根因" in out and "root here" in out
    assert "方案" in out and "sol here" in out
    assert "命令" in out and "cjc fix" in out
