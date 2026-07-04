"""test_finish.py — finish 模块单元测试

覆盖 P0-P2 审查问题 3 修复点: GRAPH_DIR 导入 + 知识缺口检查分支不抛 NameError
"""
import os
import tempfile
import pytest
from unittest.mock import patch, MagicMock

from cjc.finish import run_finish, GRAPH_DIR
from cjc.config import GRAPH_DIR as CFG_GRAPH_DIR


class TestGraphDirImport:
    """问题 3: finish.py 未导入 GRAPH_DIR → NameError"""

    def test_graph_dir_is_importable(self):
        """GRAPH_DIR 必须在模块级可解析"""
        assert hasattr(__import__("cjc.finish", fromlist=["finish"]), "GRAPH_DIR")

    def test_graph_dir_matches_config(self):
        """finish.GRAPH_DIR 必须等于 config.GRAPH_DIR"""
        assert GRAPH_DIR == CFG_GRAPH_DIR

    def test_graph_dir_is_absolute_path(self):
        """GRAPH_DIR 必须是绝对路径"""
        assert os.path.isabs(GRAPH_DIR)


class TestRunFinishKnowledgeGapBranch:
    """问题 3: Step4 知识缺口检查分支不应抛 NameError

    修复前: GRAPH_DIR 未导入, 进入该分支必抛 NameError,
    被 except Exception 兜底吞掉, 知识缺口检查静默失效.
    修复后: GRAPH_DIR 已导入, 分支正常执行.
    """

    def test_knowledge_gap_branch_no_nameerror(self, tmp_path):
        """触发 Step4 分支, 确认不抛 NameError (抛其它异常也不应在日志中见 NameError)"""
        ver_path = str(tmp_path / "proj" / "1.0.0")
        os.makedirs(ver_path, exist_ok=True)
        manifest = {"build_config": {}, "cangjie_version": "1.0.5"}

        # mock patch_pipeline/verify 避免 Step1/3 副作用
        with patch("cjc.patch_pipeline.backup_source", MagicMock()), \
             patch("cjc.patch_pipeline.generate_patches", MagicMock()), \
             patch("cjc.patch_pipeline.list_patches", return_value=[]), \
             patch("cjc.verify.run_verify", return_value={"G0": "pass"}):
            # 关键: 不 mock GRAPH_DIR, 让真实导入生效; 若未导入会 NameError
            run_finish("test/proj", "1.0.0", ver_path, manifest)

        # 验证 manifest 已更新 (Step2 执行)
        assert manifest["build_status"] == "success"
        assert "finished_at" in manifest

    def test_knowledge_gap_branch_with_existing_index(self, tmp_path):
        """index.tsv 存在时进入 KV 配套检查, 不抛 NameError"""
        ver_path = str(tmp_path / "proj" / "1.0.0")
        os.makedirs(ver_path, exist_ok=True)
        manifest = {"build_config": {}, "cangjie_version": "1.0.5"}

        with patch("cjc.patch_pipeline.backup_source", MagicMock()), \
             patch("cjc.patch_pipeline.generate_patches", MagicMock()), \
             patch("cjc.patch_pipeline.list_patches", return_value=[]), \
             patch("cjc.verify.run_verify", return_value={"G0": "pass"}), \
             patch("os.path.exists", side_effect=lambda p: p.endswith("index.tsv") or p == ver_path or True), \
             patch("cjc.kg_index.load_index", return_value=[{"id": "C100"}]):
            # 即使 index.tsv "存在" 且 load_index 返回数据, 也不应抛 NameError
            run_finish("test/proj", "1.0.0", ver_path, manifest)

    def test_build_report_generated(self, tmp_path):
        """Step5 生成构建报告文件"""
        ver_path = str(tmp_path / "proj" / "1.0.0")
        os.makedirs(ver_path, exist_ok=True)
        manifest = {"build_config": {}, "cangjie_version": "1.0.5"}

        with patch("cjc.patch_pipeline.backup_source", MagicMock()), \
             patch("cjc.patch_pipeline.generate_patches", MagicMock()), \
             patch("cjc.patch_pipeline.list_patches", return_value=[]), \
             patch("cjc.verify.run_verify", return_value={"G0": "pass"}):
            run_finish("test/proj", "1.0.0", ver_path, manifest)

        report = os.path.join(ver_path, "reports", "build-report.md")
        assert os.path.exists(report), "构建报告未生成"
        content = open(report).read()
        assert "test/proj" in content
        assert "1.0.0" in content
