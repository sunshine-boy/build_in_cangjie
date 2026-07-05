"""tests/test_root_cause.py — F2 构建失败根因分类器测试

覆盖 root_cause.py 的核心路径:
  - classify_error: 模式匹配 + 步骤推断 + 置信度
  - analyze_failure: manifest 加载 + 分类 + KG 匹配容错
  - cmd_root_cause: CLI 入口分流
"""
import os
import sys
import json
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.root_cause import classify_error, analyze_failure, cmd_root_cause


# ─── classify_error: 模式匹配 ─────────────────────────────────

class TestClassifyError:
    def test_missing_import_pattern(self):
        """unresolved reference → missing_import"""
        r = classify_error("unresolved reference to std.collection", "Step4")
        assert r["primary"] == "compilation"
        assert r["sub_class"] == "missing_import"
        assert r["confidence"] == "high"
        assert r["step_category"] == "compilation"

    def test_type_mismatch_pattern(self):
        """type mismatch → type_error"""
        r = classify_error("type mismatch: expected Int, got String", "Step4")
        assert r["sub_class"] == "type_error"
        assert r["confidence"] == "high"

    def test_timeout_pattern(self):
        """timeout → timeout 子类"""
        r = classify_error("build timeout after 60s", "Step4")
        assert r["sub_class"] == "timeout"
        assert r["confidence"] == "high"

    def test_package_not_found(self):
        r = classify_error("package stdx not found", "Step2")
        assert r["sub_class"] == "package_not_found"
        assert r["primary"] == "dependency"

    def test_step_only_no_pattern_match(self):
        """无错误模式匹配时, 用步骤推断子类"""
        r = classify_error("some unknown gibberish error", "Step5")
        assert r["sub_class"] == "test_failure"  # = step_cat
        assert r["confidence"] == "medium"  # sub_class == step_cat

    def test_no_step_no_pattern(self):
        """无步骤且无模式匹配 → sub_class 回退为 step_cat (unknown), confidence=medium"""
        r = classify_error("totally unknown error")
        assert r["step_category"] == "unknown"
        assert r["primary"] == "unknown"
        # 无 step → step_cat="unknown", sub_class 回退为 "unknown" = step_cat → medium
        assert r["sub_class"] == "unknown"
        assert r["confidence"] == "medium"

    def test_suggestions_non_empty(self):
        """修复建议列表非空"""
        r = classify_error("unresolved reference to std.io", "Step4")
        assert isinstance(r["suggestions"], list)
        assert len(r["suggestions"]) > 0

    def test_step5_test_failure(self):
        r = classify_error("test case failed", "Step5")
        assert r["primary"] == "test_failure"

    def test_step2_dependency(self):
        r = classify_error("cannot find module stdx", "Step2")
        assert r["primary"] == "dependency"
        assert r["sub_class"] == "missing_module"


# ─── analyze_failure: manifest 加载 + KG 容错 ─────────────────

class TestAnalyzeFailure:
    def test_nonexistent_project(self):
        """不存在项目 → classification.unknown, kg_matches=[]"""
        r = analyze_failure("nonexistent/project", "1.0.0")
        assert r["project"] == "nonexistent/project"
        assert "classification" in r
        # 不存在的项目, error_msg 为 None
        assert r["classification"]["primary"] == "unknown"
        assert r["kg_matches"] == []

    def test_with_explicit_error_msg(self):
        """显式错误消息 → classify_error 路径"""
        r = analyze_failure("x/y", "1.0.0", error_msg="unresolved reference to std.io", step="Step4")
        assert r["classification"]["sub_class"] == "missing_import"
        assert r["classification"]["primary"] == "compilation"

    def test_result_contains_metadata(self):
        """结果含 project/version/analyzed_at"""
        r = analyze_failure("x/y", "2.0.0", error_msg="type mismatch", step="Step4")
        assert r["project"] == "x/y"
        assert r["version"] == "2.0.0"
        assert "analyzed_at" in r

    def test_kg_match_field_present(self):
        """kg_hit 字段存在 (engine_v2 可能不可用, 应容错)"""
        r = analyze_failure("x/y", "1.0.0", error_msg="unresolved reference", step="Step4")
        assert "kg_hit" in r or "kg_matches" in r


# ─── cmd_root_cause: CLI 入口分流 ──────────────────────────────

class TestCmdRootCause:
    def test_no_args_shows_usage(self, capsys):
        cmd_root_cause([])
        out = capsys.readouterr().out
        assert "用法" in out

    def test_analyze_subcommand(self, capsys):
        cmd_root_cause(["analyze", "Step4", "unresolved", "reference", "to", "std.io"])
        out = capsys.readouterr().out
        assert "根因" in out
        assert "missing_import" in out or "compilation" in out

    def test_analyze_missing_args(self, capsys):
        """analyze 缺少参数 → 用法提示"""
        cmd_root_cause(["analyze", "Step4"])
        out = capsys.readouterr().out
        assert "用法" in out
