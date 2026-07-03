"""tests/test_agent_runner.py — AI Agent 执行器 (路线图 G0)

覆盖 agent_runner.py / agent_task.py / agent_topology.py 的纯函数:
  - _format_context_as_prompt: 上下文→Prompt 格式化
  - _gen_dsl: CangjieMagic DSL 生成
  - _gen_magic_cli_prompt: CLI 提示词生成
  - _agent_task_summary: 任务汇总 (空数据)
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.agent_runner import (
    _format_context_as_prompt,
    _gen_dsl,
    _gen_magic_cli_prompt,
)
from cjc.agent_task import _agent_task_summary
from cjc.agent_topology import _show_agent_topology


class TestFormatContextAsPrompt:
    """_format_context_as_prompt 上下文格式化"""

    @pytest.fixture
    def sample_context(self):
        return {
            "task": {"project": "h/hello4cj", "version": "1.0", "task_type": "build",
                     "created_at": "2026-07-04"},
            "environment": {"platform": "macos", "arch": "aarch64",
                            "cangjie_version": "1.0.5"},
            "manifest": {"build_status": "registered"},
            "skills": {"resolved_skills": ["cjc", "cjpm"],
                       "cangjie_skills": {"my_skill": {"title": "My Skill"}}},
            "protocol": {"iron_rules": ["R1: 必须通过 cjc-run.py build 执行"],
                         "quality_gates": ["G0", "G1"]},
            "workflow": {"build_cmd": "cjc-run.py build h/hello4cj 1.0",
                         "verify_cmd": "cjc-run.py verify-build h/hello4cj",
                         "engine_cmd": 'cjc-run.py engine "<error>"',
                         "finish_cmd": "cjc-run.py finish h/hello4cj 1.0 success"},
        }

    def test_contains_project(self, sample_context):
        prompt = _format_context_as_prompt(sample_context)
        assert "h/hello4cj" in prompt
        assert "1.0" in prompt

    def test_contains_iron_rules(self, sample_context):
        prompt = _format_context_as_prompt(sample_context)
        assert "R1" in prompt

    def test_contains_workflow(self, sample_context):
        prompt = _format_context_as_prompt(sample_context)
        assert "cjc-run.py build" in prompt

    def test_contains_skills(self, sample_context):
        prompt = _format_context_as_prompt(sample_context)
        assert "cjc" in prompt or "My Skill" in prompt

    def test_contains_protocol(self, sample_context):
        prompt = _format_context_as_prompt(sample_context)
        assert "agent report" in prompt

    def test_format_is_string(self, sample_context):
        prompt = _format_context_as_prompt(sample_context)
        assert isinstance(prompt, str)
        assert len(prompt) > 100

    def test_different_project(self):
        ctx = {
            "task": {"project": "m/markdown4cj", "version": "2.0",
                     "task_type": "test", "created_at": ""},
            "environment": {"platform": "linux", "arch": "x86_64",
                            "cangjie_version": "1.0.5"},
            "manifest": {"build_status": "registered"},
            "skills": {"resolved_skills": [], "cangjie_skills": {}},
            "protocol": {"iron_rules": [], "quality_gates": []},
            "workflow": {"build_cmd": "", "verify_cmd": "",
                         "engine_cmd": "", "finish_cmd": ""},
        }
        prompt = _format_context_as_prompt(ctx)
        assert "markdown4cj" in prompt
        assert "test" in prompt


class TestGenDsl:
    """_gen_dsl CangjieMagic DSL"""

    def test_contains_project(self):
        dsl = _gen_dsl("h/hello4cj", "1.0")
        assert isinstance(dsl, str)
        assert "hello4cj" in dsl

    def test_contains_version(self):
        dsl = _gen_dsl("m/test", "2.0.0")
        assert "2.0.0" in dsl


class TestGenMagicCliPrompt:
    """_gen_magic_cli_prompt CLI 提示词"""

    def test_returns_dict(self):
        prompts = _gen_magic_cli_prompt("h/hello4cj", "1.0")
        assert isinstance(prompts, dict)

    def test_contains_tasks(self):
        prompts = _gen_magic_cli_prompt("h/hello4cj", "1.0")
        assert len(prompts) > 0


class TestAgentTaskSummary:
    """_agent_task_summary 任务汇总"""

    def test_structure_keys(self):
        s = _agent_task_summary()
        for key in ("total", "by_status", "by_project", "gates_passed", "nodes", "last_dispatch"):
            assert key in s


class TestAgentTopology:
    """_show_agent_topology 拓扑视图"""

    def test_no_error_empty(self, capsys):
        _show_agent_topology()
        captured = capsys.readouterr()
        assert "拓扑" in captured.out or "空" in captured.out or "无" in captured.out
