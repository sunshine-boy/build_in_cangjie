"""tests/test_ci_generator.py — cjc.ci_generator CI 模板生成测试

覆盖 ci_generator.py 的核心路径:
  - cmd_ci_init: CLI 入口 (--workflow=ci/release/all + --output=)
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.ci_generator import cmd_ci_init


def test_cmd_ci_init_all(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("cjc.config.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.ci_generator.PROJECT_ROOT", str(tmp_path))
    cmd_ci_init([])
    out = capsys.readouterr().out
    assert "ci.yml" in out
    assert "release.yml" in out
    assert (tmp_path / ".github" / "workflows" / "ci.yml").exists()
    assert (tmp_path / ".github" / "workflows" / "release.yml").exists()


def test_cmd_ci_init_ci_only(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("cjc.config.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.ci_generator.PROJECT_ROOT", str(tmp_path))
    cmd_ci_init(["--workflow=ci"])
    out = capsys.readouterr().out
    assert "ci.yml" in out
    assert "release.yml" not in out
    assert (tmp_path / ".github" / "workflows" / "ci.yml").exists()
    assert not (tmp_path / ".github" / "workflows" / "release.yml").exists()


def test_cmd_ci_init_release_only(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("cjc.config.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.ci_generator.PROJECT_ROOT", str(tmp_path))
    cmd_ci_init(["--workflow=release"])
    out = capsys.readouterr().out
    assert "release.yml" in out
    assert not (tmp_path / ".github" / "workflows" / "ci.yml").exists()
    assert (tmp_path / ".github" / "workflows" / "release.yml").exists()


def test_cmd_ci_init_custom_output(tmp_path, monkeypatch, capsys):
    out_dir = tmp_path / "custom" / "wf"
    monkeypatch.setattr("cjc.config.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.ci_generator.PROJECT_ROOT", str(tmp_path))
    cmd_ci_init([f"--output={out_dir}"])
    assert (out_dir / "ci.yml").exists()
    assert (out_dir / "release.yml").exists()


def test_cmd_ci_init_content_has_actions(tmp_path, monkeypatch):
    """生成的 YAML 含 GitHub Actions 关键字段"""
    monkeypatch.setattr("cjc.config.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.ci_generator.PROJECT_ROOT", str(tmp_path))
    cmd_ci_init(["--workflow=ci"])
    content = (tmp_path / ".github" / "workflows" / "ci.yml").read_text()
    assert "on:" in content or "jobs:" in content  # GitHub Actions 字段
