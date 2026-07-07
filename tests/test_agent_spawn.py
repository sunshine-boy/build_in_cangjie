"""tests/test_agent_spawn.py — 子Agent 上下文生成测试

覆盖 agent_spawn.py:
  - _format_context_as_prompt: 上下文 → AtomCode Prompt 格式化
  - generate_subagent_context: 上下文生成 (含 SKILL/铁律/工作流)
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.agent_spawn import _format_context_as_prompt, generate_subagent_context


# ─── _format_context_as_prompt ───────────────────────────────

class TestFormatContextAsPrompt:
    def _sample_context(self):
        return {
            "task": {"project": "p1", "version": "1.0.0", "task_type": "build", "created_at": "2026-07-05"},
            "environment": {"platform": "macos", "arch": "arm64", "cangjie_version": "1.0.5"},
            "manifest": {"build_status": "registered"},
            "protocol": {"iron_rules": ["R1 先匹配知识图谱", "R2 依赖缺失先查 cj-pkgs"]},
            "workflow": {"build_cmd": "cjc-run.py build p1 1.0.0",
                         "verify_cmd": "cjc-run.py verify-build p1",
                         "engine_cmd": "cjc-run.py engine \"err\"",
                         "finish_cmd": "cjc-run.py finish p1"},
            "skills": {"resolved_skills": ["cjpm", "cjc"], "cangjie_skills": {}},
        }

    def test_contains_task_info(self):
        ctx = self._sample_context()
        out = _format_context_as_prompt(ctx)
        assert "子Agent编译任务" in out
        assert "p1 v1.0.0" in out
        assert "build" in out

    def test_contains_environment(self):
        ctx = self._sample_context()
        out = _format_context_as_prompt(ctx)
        assert "macos" in out
        assert "arm64" in out
        assert "1.0.5" in out

    def test_contains_iron_rules(self):
        ctx = self._sample_context()
        out = _format_context_as_prompt(ctx)
        assert "R1" in out
        assert "R2" in out
        assert "铁律" in out

    def test_contains_workflow_commands(self):
        ctx = self._sample_context()
        out = _format_context_as_prompt(ctx)
        assert "cjc-run.py build p1 1.0.0" in out
        assert "cjc-run.py verify-build p1" in out
        assert "cjc-run.py engine" in out

    def test_contains_complete_protocol(self):
        """含完成协议 (agent report 命令)"""
        ctx = self._sample_context()
        out = _format_context_as_prompt(ctx)
        assert "agent report p1 1.0.0" in out

    def test_lists_resolved_skills(self):
        ctx = self._sample_context()
        out = _format_context_as_prompt(ctx)
        assert "cjpm" in out and "cjc" in out

    def test_cangjie_skills_titles(self):
        ctx = self._sample_context()
        ctx["skills"]["cangjie_skills"] = {"cjpm": {"title": "包管理"}}
        out = _format_context_as_prompt(ctx)
        assert "包管理" in out


# ─── generate_subagent_context ───────────────────────────────

class TestGenerateSubagentContext:
    def test_returns_context_dict(self):
        """返回含 task/environment/manifest/protocol/workflow/skills 的 dict"""
        ctx = generate_subagent_context("p1", "1.0.0", "build")
        assert isinstance(ctx, dict)
        assert "task" in ctx
        assert "environment" in ctx
        assert "protocol" in ctx
        assert "workflow" in ctx

    def test_task_fields(self):
        ctx = generate_subagent_context("p1", "1.0.0", "build")
        assert ctx["task"]["project"] == "p1"
        assert ctx["task"]["version"] == "1.0.0"
        assert ctx["task"]["task_type"] == "build"

    def test_environment_has_platform(self):
        ctx = generate_subagent_context("p1", "1.0.0")
        assert "platform" in ctx["environment"]
        assert "arch" in ctx["environment"]

    def test_protocol_has_iron_rules(self):
        ctx = generate_subagent_context("p1", "1.0.0")
        assert "iron_rules" in ctx["protocol"]
        assert isinstance(ctx["protocol"]["iron_rules"], list)
        assert len(ctx["protocol"]["iron_rules"]) > 0

    def test_workflow_has_commands(self):
        ctx = generate_subagent_context("p1", "1.0.0")
        assert "build_cmd" in ctx["workflow"]
        assert "verify_cmd" in ctx["workflow"]

    def test_default_task_type_build(self):
        ctx = generate_subagent_context("p1", "1.0.0")
        assert ctx["task"]["task_type"] == "build"
