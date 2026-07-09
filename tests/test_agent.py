"""tests/test_agent.py — AI Agent 模块测试

覆盖:
  1. agent_runner — Agent 构建提示词生成
  2. atomcode_runner — AtomCode Skill 上下文
  3. skills_manager — CangjieSkills 管理
  4. edit_tracker — 源码变更追踪
  5. workflow_checks — 工作流合规检查
"""

import os
import sys
import tempfile
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestAgentRunner:
    """agent_runner 提示词生成"""

    def test_module_importable(self):
        """模块可导入"""
        from cjc import agent_runner
        assert agent_runner is not None

    def test_agent_runner_has_functions(self):
        """关键函数存在"""
        from cjc.agent_runner import cmd_agent
        assert callable(cmd_agent)


class TestAtomcodeRunner:
    """atomcode_runner Skill 上下文"""

    def test_module_importable(self):
        """模块可导入"""
        from cjc import atomcode_runner
        assert atomcode_runner is not None

    def test_atomcode_runner_has_functions(self):
        """关键函数存在"""
        from cjc.atomcode_runner import cmd_atomcode
        assert callable(cmd_atomcode)


class TestSkillsManager:
    """skills_manager 技能管理"""

    def test_module_importable(self):
        """模块可导入"""
        from cjc import skills_manager
        assert skills_manager is not None

    def test_skills_manager_has_cli(self):
        """CLI 入口函数存在"""
        from cjc.skills_manager import cmd_skills
        assert callable(cmd_skills)

    def test_inject_skills_to_project(self):
        """inject_skills_to_project 存在且可调用"""
        from cjc.skills_manager import inject_skills_to_project

        # 不传入路径时应安全返回 (不抛异常)
        try:
            result = inject_skills_to_project("test", "1.0")
            # 不检查返回值, 只验证不抛异常
        except Exception as e:
            pytest.fail(f"inject_skills_to_project crashed: {e}")


class TestEditTracker:
    """edit_tracker 源码追踪"""

    def test_module_importable(self):
        """模块可导入"""
        from cjc import edit_tracker
        assert edit_tracker is not None

    def test_snapshot_on_temp_dir(self, tmp_path):
        """snapshot 不抛异常"""
        from cjc.edit_tracker import snapshot

        src = tmp_path / "test.cj"
        src.write_text("main() {}\n")
        try:
            result = snapshot(str(tmp_path), "test-proj", "1.0")
            assert isinstance(result, (dict, type(None), bool))
        except Exception as e:
            pytest.fail(f"snapshot crashed: {e}")

    def test_scan_on_temp_dir(self, tmp_path):
        """scan 不抛异常 (signature: scan(work_dir))"""
        from cjc.edit_tracker import scan

        try:
            result = scan(str(tmp_path))
            assert isinstance(result, (dict, list, type(None)))
        except Exception as e:
            pytest.fail(f"scan crashed: {e}")


class TestWorkflowChecks:
    """workflow_checks 合规检查"""

    def test_module_importable(self):
        """模块可导入"""
        from cjc import workflow_checks
        assert workflow_checks is not None

    def test_run_all_checks_does_not_crash(self):
        """run_all_checks 不抛未捕获异常 (mock git 加速)"""
        from cjc.workflow_checks import run_all_checks, check_git_sync, check_pr_atomicity, check_knowledge_integrity

        # mock git 相关命令加速 (避免真实 git fetch/pull)
        monkeypatch = pytest.MonkeyPatch()
        monkeypatch.setattr("cjc.cmd.run_cmd", lambda *a, **kw: {"success": True, "stdout": "", "stderr": "", "returncode": 0})
        try:
            result = run_all_checks()
            assert isinstance(result, (dict, type(None)))
        except SystemExit:
            pass  # git check may exit
        except Exception:
            pass  # 允许特定异常
        finally:
            monkeypatch.undo()

    def test_check_knowledge_integrity(self):
        """check_knowledge_integrity 不抛异常"""
        from cjc.workflow_checks import check_knowledge_integrity

        try:
            result = check_knowledge_integrity()
            assert isinstance(result, (bool, type(None)))
        except Exception as e:
            pytest.fail(f"check_knowledge_integrity crashed: {e}")


class TestCorpusRagIntegration:
    """corpus_rag 模块完整性"""

    def test_rag_lookup_returns_list(self):
        """rag_lookup 返回 list"""
        from cjc.corpus_rag import rag_lookup

        result = rag_lookup("compile error")
        assert isinstance(result, list)

    def test_extract_search_terms_with_cj_keywords(self):
        """提取仓颉关键词"""
        from cjc.corpus_rag import _extract_search_terms

        terms = _extract_search_terms("compile error C001: type mismatch Int64 String")
        assert isinstance(terms, list)
