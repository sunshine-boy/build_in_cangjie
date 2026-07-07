"""tests/test_skill_spec.py — cjc.skill_spec 技能规格管理测试

覆盖 skill_spec.py 的核心路径:
  - _find_skill_dir: 技能目录查找 (直接路径/索引搜索/未找到)
  - _cmd_skills_info: 技能详情 (含/不含 .skillspec)
  - _cmd_skills_search: 社区技能搜索 (本地匹配/无匹配/内置建言)
"""
import os
import sys
import json

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.skill_spec import _find_skill_dir, _cmd_skills_info, _cmd_skills_search
import cjc.skill_spec


# ─── _find_skill_dir ──────────────────────────────────────────────

def test_find_skill_dir_direct(tmp_path, monkeypatch):
    """直接路径存在 → 返回 (spec, skill_dir)"""
    skill_dir = tmp_path / "my_skill"
    skill_dir.mkdir()
    (skill_dir / ".skillspec").write_text("name: my_skill\n")
    monkeypatch.setattr("cjc.skill_spec._get_skills_path", lambda n: str(skill_dir))
    spec, d = _find_skill_dir("my_skill")
    assert d == str(skill_dir)
    assert spec is not None and spec.endswith(".skillspec")


def test_find_skill_dir_no_spec(tmp_path, monkeypatch):
    """目录存在但无 .skillspec → spec=None"""
    skill_dir = tmp_path / "no_spec"
    skill_dir.mkdir()
    monkeypatch.setattr("cjc.skill_spec._get_skills_path", lambda n: str(skill_dir))
    spec, d = _find_skill_dir("no_spec")
    assert d == str(skill_dir)
    assert spec is None


def test_find_skill_dir_not_found(tmp_path, monkeypatch, capsys):
    """技能不存在 → (None, None) + ERROR 提示"""
    monkeypatch.setattr("cjc.skill_spec._get_skills_path", lambda n: str(tmp_path / "no_such"))
    monkeypatch.setattr("cjc.skill_spec._skills_index_path", lambda: str(tmp_path / "no_index"))
    spec, d = _find_skill_dir("no_such_skill_xyz")
    assert spec is None and d is None
    out = capsys.readouterr().out
    assert "未找到技能" in out


def test_find_skill_dir_index_search(tmp_path, monkeypatch):
    """直接路径无 → 走索引搜索匹配"""
    monkeypatch.setattr("cjc.skill_spec._get_skills_path", lambda n: str(tmp_path / "no_direct"))
    skill_dir = tmp_path / "indexed_skill"
    skill_dir.mkdir()
    (skill_dir / ".skillspec").write_text("name: indexed\n")
    index = {"skills": [{"name": "indexed skill", "abs_path": str(skill_dir / ".skillspec")}]}
    idx_path = tmp_path / "index.json"
    idx_path.write_text(json.dumps(index))
    monkeypatch.setattr("cjc.skill_spec._skills_index_path", lambda: str(idx_path))
    spec, d = _find_skill_dir("indexed")
    assert d is not None and "indexed_skill" in d


# ─── _cmd_skills_info ─────────────────────────────────────────────

def test_cmd_skills_info_not_found(monkeypatch, capsys):
    monkeypatch.setattr("cjc.skill_spec._get_skills_path", lambda n: "/no/such")
    monkeypatch.setattr("cjc.skill_spec._skills_index_path", lambda: "/no/index")
    _cmd_skills_info("no_such")
    out = capsys.readouterr().out
    assert "未找到" in out


def test_cmd_skills_info_with_spec(tmp_path, monkeypatch, capsys):
    skill_dir = tmp_path / "s1"
    skill_dir.mkdir()
    (skill_dir / ".skillspec").write_text("name: s1\nversion: 1.0\n")
    (skill_dir / "SKILL.md").write_text("# s1")
    monkeypatch.setattr("cjc.skill_spec._get_skills_path", lambda n: str(skill_dir))
    _cmd_skills_info("s1")
    out = capsys.readouterr().out
    assert "技能详情" in out
    assert ".skillspec" in out
    assert "s1" in out


def test_cmd_skills_info_no_spec_warns(tmp_path, monkeypatch, capsys):
    skill_dir = tmp_path / "s2"
    skill_dir.mkdir()
    monkeypatch.setattr("cjc.skill_spec._get_skills_path", lambda n: str(skill_dir))
    _cmd_skills_info("s2")
    out = capsys.readouterr().out
    assert "无 .skillspec" in out


# ─── _cmd_skills_search ───────────────────────────────────────────

def test_cmd_skills_search_no_local_match(monkeypatch, tmp_path, capsys):
    """本地无匹配 → 显示无匹配 + 社区注册表"""
    monkeypatch.setattr("cjc.skill_spec._skills_index_path", lambda: str(tmp_path / "no_idx"))
    _cmd_skills_search("xyz_unknown")
    out = capsys.readouterr().out
    assert "本地无匹配" in out
    assert "社区注册表" in out


def test_cmd_skills_search_local_match(monkeypatch, tmp_path, capsys):
    idx = {"skills": [{"name": "ffi-adapter", "title": "FFI 适配", "type": "builtin"}]}
    idx_path = tmp_path / "idx.json"
    idx_path.write_text(json.dumps(idx))
    monkeypatch.setattr("cjc.skill_spec._skills_index_path", lambda: str(idx_path))
    _cmd_skills_search("ffi")
    out = capsys.readouterr().out
    assert "本地匹配" in out
    assert "ffi-adapter" in out


def test_cmd_skills_search_builtin_suggestion(monkeypatch, tmp_path, capsys):
    """查询匹配内置建言关键词 → 推荐创建"""
    monkeypatch.setattr("cjc.skill_spec._skills_index_path", lambda: str(tmp_path / "no_idx"))
    _cmd_skills_search("debug")
    out = capsys.readouterr().out
    assert "推荐创建" in out
    assert "concurrent-debug" in out


def test_cmd_skills_search_no_suggestion_lists_all(monkeypatch, tmp_path, capsys):
    """查询无匹配建言 → 列出全部内置模板"""
    monkeypatch.setattr("cjc.skill_spec._skills_index_path", lambda: str(tmp_path / "no_idx"))
    _cmd_skills_search("zzz_no_match")
    out = capsys.readouterr().out
    assert "可创建的内置技能模板" in out
    assert "ffi-adapter" in out  # 列出全部
