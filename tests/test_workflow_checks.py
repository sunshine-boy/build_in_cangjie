"""tests/test_workflow_checks.py — cjc.workflow_checks W1-W5 工作流合规测试

覆盖 workflow_checks.py 的核心路径:
  - check_git_sync: W1 主仓库同步 (非git/无远程/已同步/落后)
  - check_pr_atomicity: W2 PR 原子性 (分支命名约定)
  - check_ci_simulation: W3 CI 模拟验证 (构建报告存在性)
  - check_knowledge_integrity: W4 知识图谱完整性 (KV/MD 配套)
  - run_all_checks: W1-W5 汇总
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.workflow_checks import (
    check_git_sync, check_pr_atomicity, check_ci_simulation,
    check_knowledge_integrity, run_all_checks,
)
import cjc.workflow_checks


# ─── check_git_sync: W1 ───────────────────────────────────────────

def test_check_git_sync_non_git_repo(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.config.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.workflow_checks.PROJECT_ROOT", str(tmp_path))
    assert check_git_sync() == 2


def test_check_git_sync_no_remote(monkeypatch, tmp_path):
    (tmp_path / ".git").mkdir()
    monkeypatch.setattr("cjc.config.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.workflow_checks.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr(cjc.workflow_checks, "run_cmd", lambda *a, **kw: {"success": False, "stdout": "", "stderr": ""})
    assert check_git_sync() == 0  # 无远程跳过


def test_check_git_sync_in_sync(monkeypatch, tmp_path):
    (tmp_path / ".git").mkdir()
    monkeypatch.setattr("cjc.config.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.workflow_checks.PROJECT_ROOT", str(tmp_path))
    def fake(cmd, **kw):
        if "get-url" in str(cmd):
            return {"success": True, "stdout": "url", "stderr": ""}
        if "fetch" in str(cmd):
            return {"success": True, "stdout": "", "stderr": ""}
        if "rev-parse" in str(cmd):
            return {"success": True, "stdout": "abc123\n", "stderr": ""}
        return {"success": True, "stdout": "", "stderr": ""}
    monkeypatch.setattr(cjc.workflow_checks, "run_cmd", fake)
    assert check_git_sync() == 0


def test_check_git_sync_behind(monkeypatch, tmp_path, capsys):
    (tmp_path / ".git").mkdir()
    monkeypatch.setattr("cjc.config.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.workflow_checks.PROJECT_ROOT", str(tmp_path))
    def fake(cmd, **kw):
        if "get-url" in str(cmd):
            return {"success": True, "stdout": "url", "stderr": ""}
        if "fetch" in str(cmd):
            return {"success": True, "stdout": "", "stderr": ""}
        if "abbrev-ref" in str(cmd):
            return {"success": True, "stdout": "main\n", "stderr": ""}
        if "HEAD" in str(cmd) and "origin" not in str(cmd):
            return {"success": True, "stdout": "local_sha\n", "stderr": ""}
        if "origin" in str(cmd):
            return {"success": True, "stdout": "remote_sha\n", "stderr": ""}
        return {"success": True, "stdout": "", "stderr": ""}
    monkeypatch.setattr(cjc.workflow_checks, "run_cmd", fake)
    assert check_git_sync() == 1
    out = capsys.readouterr().out
    assert "落后" in out


def test_git_sync_blocking_exits(monkeypatch, tmp_path):
    (tmp_path / ".git").mkdir()
    monkeypatch.setattr("cjc.config.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.workflow_checks.PROJECT_ROOT", str(tmp_path))
    def fake(cmd, **kw):
        if "get-url" in str(cmd):
            return {"success": True, "stdout": "url", "stderr": ""}
        if "fetch" in str(cmd):
            return {"success": True, "stdout": "", "stderr": ""}
        if "abbrev-ref" in str(cmd):
            return {"success": True, "stdout": "main\n", "stderr": ""}
        if "HEAD" in str(cmd) and "origin" not in str(cmd):
            return {"success": True, "stdout": "local\n", "stderr": ""}
        if "origin" in str(cmd):
            return {"success": True, "stdout": "remote\n", "stderr": ""}
        return {"success": True, "stdout": "", "stderr": ""}
    monkeypatch.setattr(cjc.workflow_checks, "run_cmd", fake)
    import pytest
    with pytest.raises(SystemExit):
        check_git_sync(blocking=True)


# ─── check_pr_atomicity: W2 ───────────────────────────────────────

def test_pr_atomicity_main_branch_pass(monkeypatch):
    monkeypatch.setattr(cjc.workflow_checks, "run_cmd",
                        lambda *a, **kw: {"success": True, "stdout": "main\n", "stderr": ""})
    assert check_pr_atomicity("t/proj", "1.0.0") is True


def test_pr_atomicity_matching_branch(monkeypatch):
    monkeypatch.setattr(cjc.workflow_checks, "run_cmd",
                        lambda *a, **kw: {"success": True, "stdout": "feat/t-proj-1.0.0\n", "stderr": ""})
    assert check_pr_atomicity("t/proj", "1.0.0") is True


def test_pr_atomicity_mismatch_branch(monkeypatch, capsys):
    monkeypatch.setattr(cjc.workflow_checks, "run_cmd",
                        lambda *a, **kw: {"success": True, "stdout": "feat/other-proj\n", "stderr": ""})
    assert check_pr_atomicity("t/proj", "1.0.0") is False
    out = capsys.readouterr().out
    assert "不符合约定" in out


# ─── check_ci_simulation: W3 ──────────────────────────────────────

def test_ci_simulation_report_exists(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr("cjc.registry._resolve_project_path",
                        lambda pid: str(tmp_path / pid.replace("/", "-")))
    ver_path = tmp_path / "t-proj" / "1.0.0"
    (ver_path / "reports").mkdir(parents=True)
    (ver_path / "reports" / "build-report.md").write_text("# report")
    assert check_ci_simulation("t/proj", "1.0.0") is True
    out = capsys.readouterr().out
    assert "W3" in out


def test_ci_simulation_report_missing(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr("cjc.registry._resolve_project_path",
                        lambda pid: str(tmp_path / pid.replace("/", "-")))
    (tmp_path / "t-proj").mkdir()
    assert check_ci_simulation("t/proj", "1.0.0") is False
    out = capsys.readouterr().out
    assert "W3" in out
    assert "build_and_test.sh" in out  # 建议命令


# ─── check_knowledge_integrity: W4 ────────────────────────────────

def test_knowledge_integrity_missing_dirs(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "no_graph"))
    monkeypatch.setattr("cjc.config.DOC_DIR", str(tmp_path / "no_doc"))
    monkeypatch.setattr("cjc.workflow_checks.GRAPH_DIR", str(tmp_path / "no_graph"))
    monkeypatch.setattr("cjc.workflow_checks.DOC_DIR", str(tmp_path / "no_doc"))
    assert check_knowledge_integrity() is False
    out = capsys.readouterr().out
    assert "知识图谱目录不存在" in out or "知识文档目录不存在" in out


def test_knowledge_integrity_paired_files(monkeypatch, tmp_path, capsys):
    graph = tmp_path / "graph"
    doc = tmp_path / "doc"
    graph.mkdir()
    doc.mkdir()
    # KV + MD 配套
    (graph / "C001.kv").write_text("x")
    (doc / "C001.md").write_text("# C001")
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(graph))
    monkeypatch.setattr("cjc.config.DOC_DIR", str(doc))
    monkeypatch.setattr("cjc.workflow_checks.GRAPH_DIR", str(graph))
    monkeypatch.setattr("cjc.workflow_checks.DOC_DIR", str(doc))
    assert check_knowledge_integrity() is True
    out = capsys.readouterr().out
    assert "W4 通过" in out


def test_knowledge_integrity_missing_md(monkeypatch, tmp_path, capsys):
    graph = tmp_path / "graph"
    doc = tmp_path / "doc"
    graph.mkdir()
    doc.mkdir()
    (graph / "C001.kv").write_text("x")
    (graph / "C002.kv").write_text("x")
    (doc / "C001.md").write_text("# C001")  # C002 缺 MD
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(graph))
    monkeypatch.setattr("cjc.config.DOC_DIR", str(doc))
    monkeypatch.setattr("cjc.workflow_checks.GRAPH_DIR", str(graph))
    monkeypatch.setattr("cjc.workflow_checks.DOC_DIR", str(doc))
    assert check_knowledge_integrity() is False
    out = capsys.readouterr().out
    assert "缺 MD" in out


# ─── run_all_checks: W1-W5 汇总 ───────────────────────────────────

def test_run_all_checks_no_project(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr("cjc.config.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.workflow_checks.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "no_g"))
    monkeypatch.setattr("cjc.config.DOC_DIR", str(tmp_path / "no_d"))
    monkeypatch.setattr("cjc.workflow_checks.GRAPH_DIR", str(tmp_path / "no_g"))
    monkeypatch.setattr("cjc.workflow_checks.DOC_DIR", str(tmp_path / "no_d"))
    results = run_all_checks()
    assert "W1" in results
    assert "W4" in results
    assert "W2" not in results  # 无 project_id 不跑 W2/W3/W5


def test_run_all_checks_with_project(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr("cjc.config.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.workflow_checks.PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr("cjc.config.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.config.DOC_DIR", str(tmp_path / "d"))
    monkeypatch.setattr("cjc.workflow_checks.GRAPH_DIR", str(tmp_path / "g"))
    monkeypatch.setattr("cjc.workflow_checks.DOC_DIR", str(tmp_path / "d"))
    (tmp_path / "g").mkdir()
    (tmp_path / "d").mkdir()
    (tmp_path / "g" / "C001.kv").write_text("x")
    (tmp_path / "d" / "C001.md").write_text("# C001")
    results = run_all_checks("t/proj", "1.0.0", check_rework=False)
    assert "W2" in results
    assert "W3" in results
    assert "W5" not in results  # check_rework=False
