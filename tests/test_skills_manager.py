"""tests/test_skills_manager.py — CangjieSkills 管理测试

覆盖 skills_manager.py 的核心路径 (依赖 skills_store 叶模块):
  - resolve_skill_for_task: 项目名→技能解析 (无索引时容错)
  - get_skills_for_agent: 任务类型→技能上下文
  - cmd_skills: CLI 入口分流
"""
import os
import sys
import json

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.skills_manager import resolve_skill_for_task, get_skills_for_agent, cmd_skills


# ─── resolve_skill_for_task ───────────────────────────────────

class TestResolveSkillForTask:
    def test_no_index_returns_empty(self, monkeypatch, tmp_path):
        """无 skills_index.json → resolved_skills=[]"""
        monkeypatch.setattr("cjc.skills_store.SKILLS_DIR", str(tmp_path))
        r = resolve_skill_for_task("markdown4cj", "build")
        assert r["resolved_skills"] == []
        assert "未同步" in r["task_context"]
        assert r["skill_contents"] == {}

    def test_with_index_loads_skills(self, monkeypatch, tmp_path):
        """有索引+技能文件 → 加载匹配技能"""
        # 构造 SKILLS_DIR
        skills_dir = os.path.join(str(tmp_path), "skills")
        os.makedirs(skills_dir, exist_ok=True)
        # cjpm 技能
        with open(os.path.join(skills_dir, "cjpm.md"), "w") as f:
            f.write("# cjpm\n> 包管理\n## 命令\n`cjpm build`\n")
        # 索引
        index = {
            "built_at": "2026-07-05",
            "skills": [{"name": "cjpm", "title": "cjpm", "description": "包管理",
                         "abs_path": os.path.join(skills_dir, "cjpm.md"), "type": "md"}],
            "total": 1,
        }
        with open(os.path.join(skills_dir, "skills_index.json"), "w") as f:
            json.dump(index, f)

        monkeypatch.setattr("cjc.skills_store.SKILLS_DIR", skills_dir)
        r = resolve_skill_for_task("hello4cj", "build")
        assert "cjpm" in r["resolved_skills"]
        assert "cjpm" in r["skill_contents"]
        assert "## 动态解析技能" in r["task_context"]

    def test_markdown_project_matches(self, monkeypatch, tmp_path):
        """markdown4cj → 匹配 PROJECT_SKILL_MAP['markdown']"""
        skills_dir = os.path.join(str(tmp_path), "skills")
        os.makedirs(skills_dir, exist_ok=True)
        with open(os.path.join(skills_dir, "markdown.md"), "w") as f:
            f.write("# markdown\n> MD 解析\n")
        index = {"skills": [{"name": "markdown", "title": "md", "description": "",
                              "abs_path": os.path.join(skills_dir, "markdown.md"), "type": "md"}], "total": 1}
        with open(os.path.join(skills_dir, "skills_index.json"), "w") as f:
            json.dump(index, f)

        monkeypatch.setattr("cjc.skills_store.SKILLS_DIR", skills_dir)
        r = resolve_skill_for_task("markdown4cj", "build")
        assert "markdown" in r["resolved_skills"]

    def test_task_type_unknown_falls_back_build(self, monkeypatch, tmp_path):
        """未知 task_type → 回退 build 的 SKILL_MAP"""
        monkeypatch.setattr("cjc.skills_store.SKILLS_DIR", str(tmp_path))
        r = resolve_skill_for_task("hello4cj", "unknown_task")
        # 无索引, resolved_skills=[], 但应不报错
        assert r["resolved_skills"] == []


# ─── get_skills_for_agent ─────────────────────────────────────

class TestGetSkillsForAgent:
    def test_no_index_returns_empty(self, monkeypatch, tmp_path):
        monkeypatch.setattr("cjc.skills_store.SKILLS_DIR", str(tmp_path))
        assert get_skills_for_agent("build") == ""

    def test_with_index_returns_context(self, monkeypatch, tmp_path):
        skills_dir = os.path.join(str(tmp_path), "skills")
        os.makedirs(skills_dir, exist_ok=True)
        with open(os.path.join(skills_dir, "cjpm.md"), "w") as f:
            f.write("# cjpm\n> 包管理\n## 命令\n`cjpm build`\n`cjpm test`\n")
        index = {"skills": [{"name": "cjpm", "title": "cjpm", "description": "",
                              "abs_path": os.path.join(skills_dir, "cjpm.md"), "type": "md"}], "total": 1}
        with open(os.path.join(skills_dir, "skills_index.json"), "w") as f:
            json.dump(index, f)

        monkeypatch.setattr("cjc.skills_store.SKILLS_DIR", skills_dir)
        ctx = get_skills_for_agent("build")
        assert "CangjieSkills 参考" in ctx
        assert "cjpm" in ctx

    def test_test_task_type(self, monkeypatch, tmp_path):
        """test 任务 → unittest/cjpm 技能"""
        skills_dir = os.path.join(str(tmp_path), "skills")
        os.makedirs(skills_dir, exist_ok=True)
        with open(os.path.join(skills_dir, "unittest.md"), "w") as f:
            f.write("# unittest\n> 测试\n")
        index = {"skills": [{"name": "unittest", "title": "unittest", "description": "",
                              "abs_path": os.path.join(skills_dir, "unittest.md"), "type": "md"}], "total": 1}
        with open(os.path.join(skills_dir, "skills_index.json"), "w") as f:
            json.dump(index, f)

        monkeypatch.setattr("cjc.skills_store.SKILLS_DIR", skills_dir)
        ctx = get_skills_for_agent("test")
        # get_skills_for_agent 用 title 作标题, 这里 title=name=unittest
        assert "unittest" in ctx or "ut" in ctx


# ─── cmd_skills: CLI 入口分流 ─────────────────────────────────

class TestCmdSkills:
    def test_no_args_exits(self, capsys):
        try:
            cmd_skills([])
        except SystemExit:
            pass
        out = capsys.readouterr().out
        assert "用法" in out

    def test_unknown_subcommand(self, capsys):
        """未知子命令 → 不崩 (静默或用法)"""
        try:
            cmd_skills(["unknown_cmd"])
        except SystemExit:
            pass
        # 不抛异常即可
