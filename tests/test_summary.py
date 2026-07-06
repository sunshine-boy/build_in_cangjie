"""tests/test_summary.py — cjc.summary SUMMARY.md 自动生成测试

覆盖 summary.py 的核心路径:
  - generate_summary: 扫描 archives/ + knowledge/ 生成 SUMMARY.md
    (空 archives/项目收录/知识图谱分类/模块清单/版本状态)
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.summary import generate_summary
import cjc.summary


def test_generate_summary_empty_archives(monkeypatch, tmp_path):
    archives = tmp_path / "archives"
    archives.mkdir()
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(archives))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "graph"))
    monkeypatch.setattr("cjc.config.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.summary.ARCHIVES_DIR", str(archives))
    monkeypatch.setattr("cjc.summary.GRAPH_DIR", str(tmp_path / "graph"))
    monkeypatch.setattr("cjc.summary.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.kg_index.load_index", lambda: [])
    content = generate_summary()
    assert "SUMMARY.md" in content
    assert "项目概览" in content
    assert "模块清单" in content


def test_generate_summary_with_project(monkeypatch, tmp_path):
    archives = tmp_path / "archives"
    (archives / "t" / "echo4cj" / "1.0.0").mkdir(parents=True)
    import yaml
    (archives / "t" / "echo4cj" / "1.0.0" / "manifest.yaml").write_text(
        yaml.dump({"build_status": "success", "cangjie_version": "0.1.5"}))
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(archives))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.config.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.summary.ARCHIVES_DIR", str(archives))
    monkeypatch.setattr("cjc.summary.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.summary.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.kg_index.load_index", lambda: [])
    content = generate_summary()
    assert "echo4cj" in content
    assert "1.0.0" in content
    assert "success" in content


def test_generate_summary_kg_categories(monkeypatch, tmp_path):
    archives = tmp_path / "a"
    archives.mkdir()
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(archives))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.config.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.summary.ARCHIVES_DIR", str(archives))
    monkeypatch.setattr("cjc.summary.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.summary.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.kg_index.load_index", lambda: [
        {"id": "C001", "category": "compile"},
        {"id": "C002", "category": "compile"},
        {"id": "L001", "category": "link"},
    ])
    content = generate_summary()
    assert "知识图谱分类统计" in content
    assert "compile" in content
    assert "link" in content
    assert "总计" in content


def test_generate_summary_writes_file(monkeypatch, tmp_path):
    archives = tmp_path / "a"
    archives.mkdir()
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(archives))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.config.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.summary.ARCHIVES_DIR", str(archives))
    monkeypatch.setattr("cjc.summary.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.summary.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.kg_index.load_index", lambda: [])
    generate_summary()
    summary_file = tmp_path / "SUMMARY.md"
    assert summary_file.exists()
    content = summary_file.read_text()
    assert "SUMMARY.md" in content


def test_generate_summary_skips_dot_dirs(monkeypatch, tmp_path):
    """.前缀目录跳过"""
    archives = tmp_path / "archives"
    (archives / ".hidden").mkdir(parents=True)
    (archives / "t" / ".internal").mkdir(parents=True)
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(archives))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.config.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.summary.ARCHIVES_DIR", str(archives))
    monkeypatch.setattr("cjc.summary.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.summary.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.kg_index.load_index", lambda: [])
    content = generate_summary()
    assert ".hidden" not in content
    assert ".internal" not in content
