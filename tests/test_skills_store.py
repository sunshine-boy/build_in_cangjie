"""tests/test_skills_store.py — CangjieSkills 存储底层测试

覆盖 skills_store.py (O1 提取的叶模块):
  - _build_skills_index: 索引构建 (无目录/扫描/标题提取)
  - _get_skills_path / _skills_index_path: 路径解析
  - _cmd_skills_use: 技能查看 (无索引/未找到/正常)
"""
import os
import sys
import json

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.skills_store import (
    _build_skills_index, _get_skills_path, _skills_index_path,
    _cmd_skills_use, SKILLS_DIR, INDEX_FILE,
)


# ─── 路径解析 ─────────────────────────────────────────────────

class TestPath:
    def test_get_skills_path_no_args(self, monkeypatch, tmp_path):
        monkeypatch.setattr("cjc.skills_store.SKILLS_DIR", str(tmp_path))
        assert _get_skills_path() == str(tmp_path)

    def test_get_skills_path_with_subpaths(self, monkeypatch, tmp_path):
        monkeypatch.setattr("cjc.skills_store.SKILLS_DIR", str(tmp_path))
        assert _get_skills_path("a", "b.md") == os.path.join(str(tmp_path), "a", "b.md")

    def test_skills_index_path(self, monkeypatch, tmp_path):
        monkeypatch.setattr("cjc.skills_store.SKILLS_DIR", str(tmp_path))
        assert _skills_index_path() == os.path.join(str(tmp_path), INDEX_FILE)


# ─── _build_skills_index ──────────────────────────────────────

class TestBuildSkillsIndex:
    def test_no_skills_dir(self, monkeypatch, tmp_path):
        """SKILLS_DIR 不存在 → not_synced"""
        # tmp_path 已存在, 用其下不存在子路径
        nonexistent = os.path.join(str(tmp_path), "nonexistent_skills")
        monkeypatch.setattr("cjc.skills_store.SKILLS_DIR", nonexistent)
        idx = _build_skills_index()
        assert idx["status"] == "not_synced"
        assert idx["skills"] == []

    def test_empty_skills_dir(self, monkeypatch, tmp_path):
        """空 SKILLS_DIR → skills=[], total=0"""
        skills_dir = os.path.join(str(tmp_path), "skills")
        os.makedirs(skills_dir, exist_ok=True)
        monkeypatch.setattr("cjc.skills_store.SKILLS_DIR", skills_dir)
        idx = _build_skills_index()
        assert idx["total"] == 0
        assert idx["skills"] == []

    def test_scans_skill_files(self, monkeypatch, tmp_path):
        """扫描 README.md/SKILL.md/.skillspec 三类文件"""
        skills_dir = os.path.join(str(tmp_path), "skills")
        os.makedirs(skills_dir, exist_ok=True)
        # cjpm 技能 (含 SKILL.md)
        os.makedirs(os.path.join(skills_dir, "cjpm"), exist_ok=True)
        with open(os.path.join(skills_dir, "cjpm", "SKILL.md"), "w") as f:
            f.write("# cjpm\n## 包管理命令\n`cjpm build`\n")

        monkeypatch.setattr("cjc.skills_store.SKILLS_DIR", skills_dir)
        idx = _build_skills_index()
        assert idx["total"] == 1
        assert idx["skills"][0]["name"] == "cjpm"
        assert idx["skills"][0]["title"] == "cjpm"

    def test_title_extraction_from_hash(self, monkeypatch, tmp_path):
        """标题提取: # X → title"""
        skills_dir = os.path.join(str(tmp_path), "skills")
        os.makedirs(os.path.join(skills_dir, "ut"), exist_ok=True)
        with open(os.path.join(skills_dir, "ut", "README.md"), "w") as f:
            f.write("# Unit Test\n## 单元测试框架\n")
        monkeypatch.setattr("cjc.skills_store.SKILLS_DIR", skills_dir)
        idx = _build_skills_index()
        assert idx["skills"][0]["title"] == "Unit Test"

    def test_fallback_title_when_missing(self, monkeypatch, tmp_path):
        """无 # 标题 → title=skill_name (目录名)"""
        skills_dir = os.path.join(str(tmp_path), "skills")
        os.makedirs(os.path.join(skills_dir, "notitle"), exist_ok=True)
        with open(os.path.join(skills_dir, "notitle", "SKILL.md"), "w") as f:
            f.write("just some content without heading\n")
        monkeypatch.setattr("cjc.skills_store.SKILLS_DIR", skills_dir)
        idx = _build_skills_index()
        assert idx["skills"][0]["title"] == "notitle"

    def test_skips_hidden_dirs(self, monkeypatch, tmp_path):
        """跳过隐藏目录 (含 . 前缀)"""
        skills_dir = os.path.join(str(tmp_path), "skills")
        os.makedirs(os.path.join(skills_dir, ".hidden"), exist_ok=True)
        with open(os.path.join(skills_dir, ".hidden", "SKILL.md"), "w") as f:
            f.write("# hidden\n")
        os.makedirs(os.path.join(skills_dir, "visible"), exist_ok=True)
        with open(os.path.join(skills_dir, "visible", "SKILL.md"), "w") as f:
            f.write("# visible\n")
        monkeypatch.setattr("cjc.skills_store.SKILLS_DIR", skills_dir)
        idx = _build_skills_index()
        names = [s["name"] for s in idx["skills"]]
        assert "visible" in names
        assert "hidden" not in names and ".hidden" not in names


# ─── _cmd_skills_use ──────────────────────────────────────────

class TestCmdSkillsUse:
    def test_no_index_warns(self, monkeypatch, tmp_path, capsys):
        """无索引 → WARN 输出"""
        monkeypatch.setattr("cjc.skills_store.SKILLS_DIR", str(tmp_path))
        _cmd_skills_use("cjpm")
        out = capsys.readouterr().out
        assert "未同步" in out

    def test_skill_not_found(self, monkeypatch, tmp_path, capsys):
        """有索引但未找到 → ERROR"""
        skills_dir = os.path.join(str(tmp_path), "skills")
        os.makedirs(skills_dir, exist_ok=True)
        idx = {"skills": [{"name": "cjpm", "title": "cjpm", "abs_path": "/x"}]}
        with open(os.path.join(skills_dir, "skills_index.json"), "w") as f:
            json.dump(idx, f)
        monkeypatch.setattr("cjc.skills_store.SKILLS_DIR", skills_dir)
        _cmd_skills_use("nonexistent")
        out = capsys.readouterr().out
        assert "未找到" in out

    def test_skill_found_prints_content(self, monkeypatch, tmp_path, capsys):
        """找到技能 → 打印内容"""
        skills_dir = os.path.join(str(tmp_path), "skills")
        os.makedirs(skills_dir, exist_ok=True)
        skill_md = os.path.join(skills_dir, "cjpm.md")
        with open(skill_md, "w") as f:
            f.write("# cjpm\n## 包管理\n`cjpm build`\n")
        idx = {"skills": [{"name": "cjpm", "title": "cjpm", "abs_path": skill_md}]}
        with open(os.path.join(skills_dir, "skills_index.json"), "w") as f:
            json.dump(idx, f)
        monkeypatch.setattr("cjc.skills_store.SKILLS_DIR", skills_dir)
        _cmd_skills_use("cjpm")
        out = capsys.readouterr().out
        assert "技能" in out
        assert "cjpm build" in out
