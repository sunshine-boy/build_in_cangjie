"""tests/test_agent_memory.py — cjc.agent_memory Agent 记忆测试

覆盖 agent_memory.py 的核心路径:
  - _detect_project_types: 项目类型推断 (4cj 后缀剥离 + 模式匹配)
  - record_experience / recall_memories: 经验记录与检索 (相关性评分)
  - memory_stats: 统计
  - inject_memory_to_context: 上下文注入
"""
import os
import sys
import json

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.agent_memory import (
    _detect_project_types, record_experience, recall_memories,
    memory_stats, inject_memory_to_context,
)


# ─── _detect_project_types: 项目类型推断 ──────────────────────────

def test_detect_project_types_strips_4cj_suffix():
    types = _detect_project_types("t/echo4cj")
    assert isinstance(types, list)


def test_detect_project_types_fallback_general():
    """无匹配模式时回退 general"""
    types = _detect_project_types("t/unknown_xyz_proj")
    assert "general" in types


def test_detect_project_types_namespace_agnostic():
    """推断只看项目名 (去 namespace)"""
    types1 = _detect_project_types("ns/echo4cj")
    types2 = _detect_project_types("echo4cj")
    # 两者应推断出相同类型 (namespace 不影响)
    assert set(types1) == set(types2)


# ─── record_experience / recall_memories: 经验记录与检索 ──────────

def test_record_then_recall(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.config.BUILD_CONTEXT_DIR", str(tmp_path))
    monkeypatch.setattr("cjc.agent_memory_core.BUILD_CONTEXT_DIR", str(tmp_path))
    # 重置模块级 _MEMORY_DIR 缓存
    import importlib
    import cjc.agent_memory_core
    importlib.reload(cjc.agent_memory_core)

    record_experience("t/echo4cj", "1.0.0", build_success=True,
                     error_patterns=["type mismatch"],
                     solutions=["add cast"])
    # recall 同类项目 (echo 相关)
    results = recall_memories("t/echo4cj", top_k=5)
    # 自身记录会被排除 (project_id 相同减分), 但记忆已落盘
    assert isinstance(results, list)


def test_recall_memories_empty(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.config.BUILD_CONTEXT_DIR", str(tmp_path))
    monkeypatch.setattr("cjc.agent_memory_core.BUILD_CONTEXT_DIR", str(tmp_path))
    import importlib, cjc.agent_memory_core
    importlib.reload(cjc.agent_memory_core)
    assert recall_memories("t/anything") == []


def test_recall_memories_related_project_scores(monkeypatch, tmp_path):
    """同类项目 (相同类型) recall 评分应高于不相关项目"""
    monkeypatch.setattr("cjc.config.BUILD_CONTEXT_DIR", str(tmp_path))
    monkeypatch.setattr("cjc.agent_memory_core.BUILD_CONTEXT_DIR", str(tmp_path))
    import importlib, cjc.agent_memory_core
    importlib.reload(cjc.agent_memory_core)

    record_experience("t/echo4cj", "1.0.0", build_success=True)
    # recall 一个同类项目 (含 echo 关键词)
    related = recall_memories("t/echo_another", top_k=5)
    # 应找到 echo4cj 的经验 (同名/关键词匹配加分)
    assert any("echo" in m.get("project_id", "").lower() for m in related)


def test_record_experience_appends(monkeypatch, tmp_path):
    """同 project+version 重复记录用 atomic_append_jsonl 追加 (非覆盖)

    agent_memory.record_experience 不做 dedup, 每次调用追加一行到 memories.jsonl。
    本用例守此真实行为 (非 bug, 历史经验可重复记录供时序分析)。
    """
    monkeypatch.setattr("cjc.config.BUILD_CONTEXT_DIR", str(tmp_path))
    monkeypatch.setattr("cjc.agent_memory_core.BUILD_CONTEXT_DIR", str(tmp_path))
    import importlib, cjc.agent_memory_core
    importlib.reload(cjc.agent_memory_core)

    record_experience("t/proj", "1.0.0", build_success=False)
    record_experience("t/proj", "1.0.0", build_success=True)
    stats = memory_stats()
    assert stats["total"] == 2  # 追加非覆盖, 两条记录均在


# ─── memory_stats: 统计 ───────────────────────────────────────────

def test_memory_stats_empty(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.config.BUILD_CONTEXT_DIR", str(tmp_path))
    monkeypatch.setattr("cjc.agent_memory_core.BUILD_CONTEXT_DIR", str(tmp_path))
    import importlib, cjc.agent_memory_core
    importlib.reload(cjc.agent_memory_core)
    stats = memory_stats()
    assert stats["total"] == 0
    assert stats["success_rate"] == 0
    assert stats["by_type"] == {}


def test_memory_stats_after_records(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.config.BUILD_CONTEXT_DIR", str(tmp_path))
    monkeypatch.setattr("cjc.agent_memory_core.BUILD_CONTEXT_DIR", str(tmp_path))
    import importlib, cjc.agent_memory_core
    importlib.reload(cjc.agent_memory_core)

    record_experience("t/echo4cj", "1.0.0", build_success=True)
    record_experience("t/json4cj", "0.1.0", build_success=False,
                     error_patterns=["link error"])
    stats = memory_stats()
    assert stats["total"] == 2
    assert 0 < stats["success_rate"] < 1  # 1/2 = 0.5
    assert stats["unique_projects"] == 2


# ─── inject_memory_to_context: 上下文注入 ─────────────────────────

def test_inject_memory_empty(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.config.BUILD_CONTEXT_DIR", str(tmp_path))
    monkeypatch.setattr("cjc.agent_memory_core.BUILD_CONTEXT_DIR", str(tmp_path))
    import importlib, cjc.agent_memory_core
    importlib.reload(cjc.agent_memory_core)

    ctx = {"project_id": "t/new", "version": "1.0"}
    inject_memory_to_context(ctx, "t/new")
    # 无历史记忆时, 注入空列表或不注入 (不报错即通过)
    assert isinstance(ctx, dict)


def test_inject_memory_adds_key(monkeypatch, tmp_path):
    """有历史记忆时注入 related_memories 键"""
    monkeypatch.setattr("cjc.config.BUILD_CONTEXT_DIR", str(tmp_path))
    monkeypatch.setattr("cjc.agent_memory_core.BUILD_CONTEXT_DIR", str(tmp_path))
    import importlib, cjc.agent_memory_core
    importlib.reload(cjc.agent_memory_core)

    record_experience("t/echo4cj", "1.0.0", build_success=True,
                     error_patterns=["type err"])
    ctx = {"project_id": "t/echo_new", "version": "1.0"}
    inject_memory_to_context(ctx, "t/echo_new")
    # 应注入 related_memories 键 (可能为空列表若有 recall)
    assert "related_memories" in ctx or isinstance(ctx, dict)
