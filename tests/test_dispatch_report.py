"""tests/test_dispatch_report.py — 批量构建报告测试

覆盖 dispatch_report.py:
  - _generate_batch_report: 报告生成 (通过/失败/打回统计 + 文件写入)
  - generate_atomcode_tasklist: AtomCode 子任务清单生成
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.dispatch_report import _generate_batch_report, generate_atomcode_tasklist


# ─── _generate_batch_report ───────────────────────────────────

class TestGenerateBatchReport:
    def test_empty_status(self, tmp_path):
        """空 project_status → 0/0 通过"""
        path = _generate_batch_report({}, output_dir=str(tmp_path))
        assert os.path.exists(path)
        content = open(path).read()
        assert "批量构建报告" in content
        assert "0/0 通过" in content

    def test_success_and_failed_counts(self, tmp_path):
        """统计 success/failed/rejected/verified"""
        ps = {
            "p1": {"status": "success", "steps_completed": 11},
            "p2": {"status": "failed", "failed_at": "Step4", "error": "compile err"},
            "p3": {"status": "verified", "steps_completed": 11, "retries": 1},
            "p4": {"status": "rejected", "failed_at": "G5", "last_failed_gates": ["G5"]},
        }
        path = _generate_batch_report(ps, output_dir=str(tmp_path))
        content = open(path).read()
        assert "2/4 通过" in content  # success + verified
        assert "2/4 失败" in content  # failed + rejected
        assert "1 已验证" in content  # verified
        assert "1 打回" in content    # rejected
        # 通过项目列出
        assert "p1" in content and "p3" in content
        # 失败项目: failed_at 优先于 error, 故显示 Step4
        assert "Step4" in content
        # error 字段在 failed_at 缺失时才用 (验证优先级)
        ps2 = {"p5": {"status": "failed", "error": "only error field"}}
        path2 = _generate_batch_report(ps2, output_dir=str(tmp_path))
        assert "only error field" in open(path2).read()
        # 打回门禁
        assert "G5" in content

    def test_resume_cmd_in_report(self, tmp_path):
        """含 resume_cmd 的失败项目 → 报告含恢复命令"""
        ps = {"p1": {"status": "failed", "failed_at": "Step4",
                     "resume_cmd": "cjc-run.py build p1 --resume-from=Step4"}}
        path = _generate_batch_report(ps, output_dir=str(tmp_path))
        content = open(path).read()
        assert "resume-from=Step4" in content

    def test_default_output_dir(self, tmp_path, monkeypatch):
        """未指定 output_dir → 用 ARCHIVES_DIR/_batch_reports"""
        monkeypatch.setattr("cjc.dispatch_report.ARCHIVES_DIR", str(tmp_path))
        path = _generate_batch_report({"p": {"status": "success"}})
        assert "_batch_reports" in path
        assert os.path.exists(path)


# ─── generate_atomcode_tasklist ───────────────────────────────

class TestGenerateAtomcodeTasklist:
    def test_empty_projects(self):
        """空项目清单 → 仅含流程说明, 子任务数=0"""
        content = generate_atomcode_tasklist([])
        assert "**子任务数**: 0" in content  # Markdown 加粗格式
        assert "协作流程" in content
        # 无子任务卡片
        assert "子任务 #" not in content

    def test_single_project(self):
        """单项目 → 含 1 个子任务卡片"""
        projects = [{"id": "json4cj", "version": "0.1.0", "upstream_lang": "C++"}]
        content = generate_atomcode_tasklist(projects)
        assert "**子任务数**: 1" in content  # Markdown 加粗
        assert "子任务 #1: json4cj v0.1.0" in content
        assert "C++ → 仓颉" in content
        # 含构建命令
        assert "cjc-run.py build json4cj 0.1.0" in content
        # 含质量门禁 G0-G5
        assert "G0" in content and "G5" in content

    def test_multi_projects(self):
        """多项目 → 多个子任务卡片"""
        projects = [
            {"id": "p1", "version": "1.0.0"},
            {"id": "p2", "version": "2.0.0"},
        ]
        content = generate_atomcode_tasklist(projects)
        assert "子任务 #1: p1" in content
        assert "子任务 #2: p2" in content

    def test_writes_to_file(self, tmp_path):
        """output_path 指定 → 写入文件"""
        out = os.path.join(str(tmp_path), "sub", "tasks.md")
        content = generate_atomcode_tasklist([{"id": "x"}], output_path=out)
        assert os.path.exists(out)
        assert open(out).read() == content

    def test_default_lang_c(self):
        """未指定 upstream_lang → 默认 C"""
        content = generate_atomcode_tasklist([{"id": "x"}])
        assert "C → 仓颉" in content

    def test_project_id_fallback(self):
        """缺 id 字段 → 用 project_id 或 project-N"""
        content = generate_atomcode_tasklist([{"project_id": "fallback"}, {}])
        assert "fallback" in content
        assert "project-2" in content
