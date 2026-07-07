"""tests/test_kg_index.py — cjc.kg_index 知识图谱索引测试

覆盖 kg_index.py 的核心路径:
  - load_index: 加载 index.tsv (TSV 解析 + 空/缺失处理)

注: kg_index 是叶模块 (仅依赖 config), 是循环依赖消除的关键节点,
arch-lint 硬守其仅依赖 config
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.kg_index import load_index


# ─── 测试夹具: 构造 index.tsv ─────────────────────────────────────

def _write_index(tmp_path, rows, headers=None):
    """写一个 index.tsv 文件, rows 是 list[dict]"""
    p = tmp_path / "index.tsv"
    if not rows:
        with open(p, "w", encoding="utf-8") as f:
            f.write("")
        return str(p)
    cols = headers or list(rows[0].keys())
    with open(p, "w", encoding="utf-8") as f:
        f.write("\t".join(cols) + "\n")
        for r in rows:
            f.write("\t".join(str(r.get(c, "")) for c in cols) + "\n")
    return str(p)


# ─── load_index ───────────────────────────────────────────────────

def test_load_index_basic(monkeypatch, tmp_path):
    rows = [
        {"id": "C001", "title": "type mismatch", "category": "compile"},
        {"id": "C002", "title": "link error", "category": "link"},
    ]
    idx_path = _write_index(tmp_path, rows)
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path))
    monkeypatch.setattr("cjc.kg_index.GRAPH_DIR", str(tmp_path))
    entries = load_index()
    assert len(entries) == 2
    assert entries[0]["id"] == "C001"
    assert entries[0]["title"] == "type mismatch"
    assert entries[0]["category"] == "compile"


def test_load_index_empty_file(monkeypatch, tmp_path):
    idx_path = _write_index(tmp_path, [])
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path))
    monkeypatch.setattr("cjc.kg_index.GRAPH_DIR", str(tmp_path))
    assert load_index() == []


def test_load_index_missing_file(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path))
    monkeypatch.setattr("cjc.kg_index.GRAPH_DIR", str(tmp_path))
    assert load_index() == []


def test_load_index_only_header(monkeypatch, tmp_path):
    """只有表头无数据行"""
    p = tmp_path / "index.tsv"
    with open(p, "w", encoding="utf-8") as f:
        f.write("id\ttitle\tcategory\n")
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path))
    monkeypatch.setattr("cjc.kg_index.GRAPH_DIR", str(tmp_path))
    assert load_index() == []


def test_load_index_skips_blank_lines(monkeypatch, tmp_path):
    rows = [{"id": "C001", "title": "x", "category": "compile"}]
    idx_path = _write_index(tmp_path, rows)
    # 追加空行
    with open(idx_path, "a", encoding="utf-8") as f:
        f.write("\n\n   \n")
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path))
    monkeypatch.setattr("cjc.kg_index.GRAPH_DIR", str(tmp_path))
    entries = load_index()
    assert len(entries) == 1


def test_load_index_partial_columns(monkeypatch, tmp_path):
    """行字段少于表头时 zip 停于较短者 (dict 仍含全部 cols)"""
    p = tmp_path / "index.tsv"
    with open(p, "w", encoding="utf-8") as f:
        f.write("id\ttitle\tcategory\tseverity\n")
        f.write("C001\ttype mismatch\n")  # 仅 2 列, 表头 4 列
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path))
    monkeypatch.setattr("cjc.kg_index.GRAPH_DIR", str(tmp_path))
    entries = load_index()
    assert len(entries) == 1
    assert entries[0]["id"] == "C001"
    assert entries[0]["title"] == "type mismatch"


# ─── kg_index 叶节点约束 (arch-lint 硬守) ─────────────────────────

def test_kg_index_is_leaf(monkeypatch):
    """kg_index 仅依赖 config (arch-lint 硬守, 防循环依赖回归)

    `from .config import GRAPH_DIR` 的 ast.ImportFrom:
      n.module='config', n.level=1 (相对导入)
    """
    import cjc.kg_index as m
    import ast
    tree = ast.parse(open(m.__file__).read())
    imports = []
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and n.level > 0:
            imports.append(n.module or "")
    assert imports == ["config"], f"kg_index 应仅依赖 config, 实测: {imports}"
