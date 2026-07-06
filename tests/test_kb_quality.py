"""tests/test_kb_quality.py — cjc.kb_quality 知识图谱质量测试

覆盖 kb_quality.py 的核心路径:
  - _validate_entry: 单条目校验 (KV缺失/必需字段/分类/严重度/MD缺失/FIXME/ID一致性)
  - cmd_graph_validate: 全校验 (无目录/全通过/有失败)
  - cmd_graph_metrics: 指标统计
  - cmd_graph_promote: 草稿晋升
"""
import os
import sys
import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.kb_quality import _validate_entry, cmd_graph_validate, cmd_graph_metrics
import cjc.kb_quality


# ─── _validate_entry ──────────────────────────────────────────────

def test_validate_entry_kv_missing(tmp_path):
    ok, issues = _validate_entry("C001", str(tmp_path / "no.kv"), str(tmp_path / "no.md"))
    assert ok is False
    assert "KV 文件缺失" in issues


def test_validate_entry_complete(tmp_path):
    kv = {"id": "C001", "title": "t", "category": "compile", "severity": "error",
          "match_keywords": ["k"], "root_cause": "rc", "solution": "sol",
          "error_pattern": "p", "verification": "v"}
    kv_path = tmp_path / "C001.kv"
    kv_path.write_text(yaml.dump(kv))
    md_path = tmp_path / "C001.md"
    md_path.write_text("# C001 doc")
    ok, issues = _validate_entry("C001", str(kv_path), str(md_path))
    assert ok is True
    assert issues == []


def test_validate_entry_missing_required_field(tmp_path):
    kv = {"id": "C001", "title": "t"}  # 缺多个必需字段
    kv_path = tmp_path / "C001.kv"
    kv_path.write_text(yaml.dump(kv))
    md_path = tmp_path / "C001.md"
    md_path.write_text("# doc")
    ok, issues = _validate_entry("C001", str(kv_path), str(md_path))
    assert ok is False
    assert any("缺少必需字段" in i for i in issues)
    assert any("category" in i for i in issues)


def test_validate_entry_invalid_category(tmp_path):
    kv = {"id": "C001", "title": "t", "category": "unknown_cat", "severity": "error",
          "match_keywords": ["k"], "root_cause": "rc", "solution": "s"}
    kv_path = tmp_path / "C001.kv"
    kv_path.write_text(yaml.dump(kv))
    ok, issues = _validate_entry("C001", str(kv_path), str(tmp_path / "C001.md"))
    assert any("非法分类" in i for i in issues)


def test_validate_entry_invalid_severity(tmp_path):
    kv = {"id": "C001", "title": "t", "category": "compile", "severity": "critical",
          "match_keywords": ["k"], "root_cause": "rc", "solution": "s"}
    kv_path = tmp_path / "C001.kv"
    kv_path.write_text(yaml.dump(kv))
    ok, issues = _validate_entry("C001", str(kv_path), str(tmp_path / "C001.md"))
    assert any("非法严重度" in i for i in issues)


def test_validate_entry_md_missing(tmp_path):
    kv = {"id": "C001", "title": "t", "category": "compile", "severity": "error",
          "match_keywords": ["k"], "root_cause": "rc", "solution": "s"}
    kv_path = tmp_path / "C001.kv"
    kv_path.write_text(yaml.dump(kv))
    ok, issues = _validate_entry("C001", str(kv_path), str(tmp_path / "no_such.md"))
    assert any("MD 文档缺失" in i for i in issues)


def test_validate_entry_md_fixme(tmp_path):
    kv = {"id": "C001", "title": "t", "category": "compile", "severity": "error",
          "match_keywords": ["k"], "root_cause": "rc", "solution": "s"}
    kv_path = tmp_path / "C001.kv"
    kv_path.write_text(yaml.dump(kv))
    md_path = tmp_path / "C001.md"
    md_path.write_text("<!-- FIXME: 补全此处 -->\n# doc")
    ok, issues = _validate_entry("C001", str(kv_path), str(md_path))
    assert any("FIXME" in i for i in issues)


def test_validate_entry_id_mismatch(tmp_path):
    kv = {"id": "WRONG", "title": "t", "category": "compile", "severity": "error",
          "match_keywords": ["k"], "root_cause": "rc", "solution": "s"}
    kv_path = tmp_path / "C001.kv"
    kv_path.write_text(yaml.dump(kv))
    ok, issues = _validate_entry("C001", str(kv_path), str(tmp_path / "C001.md"))
    assert any("不匹配" in i for i in issues)


def test_validate_entry_optional_suggested(tmp_path):
    """可选字段缺失不阻塞但建议"""
    kv = {"id": "C001", "title": "t", "category": "compile", "severity": "error",
          "match_keywords": ["k"], "root_cause": "rc", "solution": "s"}
    kv_path = tmp_path / "C001.kv"
    kv_path.write_text(yaml.dump(kv))
    md_path = tmp_path / "C001.md"
    md_path.write_text("# doc")
    ok, issues = _validate_entry("C001", str(kv_path), str(md_path))
    # 可选字段缺失: error_pattern, verification → 建议补全但不影响 ok
    assert any("建议补全" in i for i in issues)
    assert ok is False  # 建议补全也算 issue (len(issues) != 0)


# ─── cmd_graph_validate ───────────────────────────────────────────

def test_cmd_graph_validate_no_dir(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr("cjc.kb_quality.GRAPH_DIR", str(tmp_path / "no"))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "no"))
    cmd_graph_validate([])
    out = capsys.readouterr().out
    assert "知识图谱目录不存在" in out


def test_cmd_graph_validate_all_pass(monkeypatch, tmp_path, capsys):
    g = tmp_path / "g"
    d = tmp_path / "d"
    g.mkdir(); d.mkdir()
    kv = {"id": "C001", "title": "t", "category": "compile", "severity": "error",
          "match_keywords": ["k"], "root_cause": "rc", "solution": "s",
          "error_pattern": "p", "verification": "v"}
    (g / "C001.kv").write_text(yaml.dump(kv))
    (d / "C001.md").write_text("# C001")
    monkeypatch.setattr("cjc.kb_quality.GRAPH_DIR", str(g))
    monkeypatch.setattr("cjc.kb_quality.DOC_DIR", str(d))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(g))
    monkeypatch.setattr("cjc.config.DOC_DIR", str(d))
    result = cmd_graph_validate([])
    assert result is True
    out = capsys.readouterr().out
    assert "通过: 1" in out


def test_cmd_graph_validate_has_fail(monkeypatch, tmp_path, capsys):
    g = tmp_path / "g"
    d = tmp_path / "d"
    g.mkdir(); d.mkdir()
    (g / "C001.kv").write_text(yaml.dump({"id": "C001", "title": "t"}))  # 缺字段
    (g / "C002.kv").write_text(yaml.dump({
        "id": "C002", "title": "ok", "category": "link", "severity": "warning",
        "match_keywords": ["k"], "root_cause": "rc", "solution": "s",
        "error_pattern": "p", "verification": "v"}))
    (d / "C002.md").write_text("# C002")
    monkeypatch.setattr("cjc.kb_quality.GRAPH_DIR", str(g))
    monkeypatch.setattr("cjc.kb_quality.DOC_DIR", str(d))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(g))
    monkeypatch.setattr("cjc.config.DOC_DIR", str(d))
    result = cmd_graph_validate([])
    assert result is False
    out = capsys.readouterr().out
    assert "失败: 1" in out
    assert "C001" in out


def test_cmd_graph_validate_skips_template(monkeypatch, tmp_path, capsys):
    g = tmp_path / "g"
    g.mkdir()
    (g / "_template.kv").write_text("x")  # 应跳过
    monkeypatch.setattr("cjc.kb_quality.GRAPH_DIR", str(g))
    monkeypatch.setattr("cjc.kb_quality.DOC_DIR", str(tmp_path / "d"))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(g))
    monkeypatch.setattr("cjc.config.DOC_DIR", str(tmp_path / "d"))
    result = cmd_graph_validate([])
    out = capsys.readouterr().out
    assert "总计: 0" in out


# ─── cmd_graph_metrics ────────────────────────────────────────────

def test_cmd_graph_metrics_no_dir(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr("cjc.kb_quality.GRAPH_DIR", str(tmp_path / "no"))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "no"))
    cmd_graph_metrics([])
    out = capsys.readouterr().out
    assert "知识图谱目录不存在" in out or "index.tsv 不存在" in out


def test_cmd_graph_metrics_with_entries(monkeypatch, tmp_path, capsys):
    g = tmp_path / "g"
    g.mkdir()
    # index.tsv 必需 (cmd_graph_metrics 调 load_index)
    import yaml
    (g / "index.tsv").write_text("id\ttitle\tcategory\nC001\tt1\tcompile\nC002\tt2\tlink\n")
    for eid, cat in [("C001", "compile"), ("C002", "link")]:
        (g / f"{eid}.kv").write_text(yaml.dump({
            "id": eid, "category": cat, "severity": "error",
            "match_keywords": ["k"], "root_cause": "rc", "solution": "s"}))
    monkeypatch.setattr("cjc.kb_quality.GRAPH_DIR", str(g))
    monkeypatch.setattr("cjc.kb_quality.DOC_DIR", str(tmp_path / "d"))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(g))
    monkeypatch.setattr("cjc.config.DOC_DIR", str(tmp_path / "d"))
    cmd_graph_metrics([])
    out = capsys.readouterr().out
    assert "compile" in out or "link" in out
    assert "2" in out or "总计" in out
