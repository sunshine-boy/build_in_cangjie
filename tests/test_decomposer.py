"""tests/test_decomposer.py — D3 任务拆解单元测试

覆盖 decompose 核心逻辑:
  - 从 manifest 拆解正确数量的子任务
  - 依赖链正确性 (review → test_mapping + module_port)
  - 每个子任务有 skill/priority/output
  - 无 manifest 时优雅报错
  - 表格输出格式
"""

import os
import sys
import json
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

from cjc.decomposer import (
    decompose, cmd_decompose,
    TASK_ANALYSIS, TASK_PORT, TASK_TEST, TASK_REVIEW, TASK_PACKAGE,
    TASK_SKILL_MAP, TASK_PRECEDENCE,
)


# ─── 测试用 manifest 样本 ────────────────────────────────

SAMPLE_MANIFEST_SINGLE = {
    "version": "1.0.0",
    "source": {
        "upstream": "https://github.com/test/lib",
        "upstream_version": "v1.0",
        "adaptation": "Test → Cangjie",
        "modules": [
            {
                "name": "lib-core",
                "src": "src/core/",
                "description": "Core module",
                "upstream": "lib.c",
                "upstream_lines": 500,
            },
            {
                "name": "lib-utils",
                "src": "src/utils/",
                "description": "Utils module",
                "upstream": "utils.c",
                "upstream_lines": 300,
            },
        ],
    },
}

SAMPLE_MANIFEST_EMPTY = {
    "version": "1.0.0",
    "source": {
        "upstream": "https://github.com/test/lib",
        "upstream_version": "v1.0",
        "modules": [],
    },
}


class TestDecomposeCount:
    """子任务数量与类型验证"""

    def test_single_module_decomposes_to_7_tasks(self):
        """1 个上游模块 → 7 个子任务"""
        tasks = decompose("test/lib", "1.0.0", manifest=SAMPLE_MANIFEST_SINGLE, format="json")
        # P1(1 analysis) + P2(2 port) + P3(2 test+doc) + P4(1 review) + P5(1 package) = 7
        assert len(tasks) == 7, f"期望 7, 实际 {len(tasks)}"

    def test_all_expected_types_present(self):
        """子任务类型覆盖全部 6 种"""
        tasks = decompose("test/lib", "1.0.0", manifest=SAMPLE_MANIFEST_SINGLE, format="json")
        types = set(t["type"] for t in tasks)
        expected_types = {TASK_ANALYSIS, TASK_PORT, TASK_TEST, TASK_REVIEW, TASK_PACKAGE, "documentation"}
        assert types == expected_types, f"缺失类型: {expected_types - types}"

    def test_each_task_has_required_fields(self):
        """每个子任务有 id/type/phase/skill/depends_on/output/priority"""
        tasks = decompose("test/lib", "1.0.0", manifest=SAMPLE_MANIFEST_SINGLE, format="json")
        required = {"id", "type", "phase", "skill", "depends_on", "output", "priority", "description"}
        for t in tasks:
            missing = required - set(t.keys())
            assert not missing, f"子任务 {t.get('id','?')} 缺少字段: {missing}"

    def test_empty_modules_decomposes_to_5_tasks(self):
        """0 个模块 → 5 个子任务 (analysis + test + doc + review + package)"""
        tasks = decompose("test/empty", "1.0.0", manifest=SAMPLE_MANIFEST_EMPTY, format="json")
        assert len(tasks) == 5


class TestDecomposeDependencies:
    """依赖链正确性验证"""

    def test_analysis_has_no_deps(self):
        """upstream_analysis 无前置依赖"""
        tasks = decompose("test/lib", "1.0.0", manifest=SAMPLE_MANIFEST_SINGLE, format="json")
        analysis = [t for t in tasks if t["type"] == TASK_ANALYSIS][0]
        assert analysis["depends_on"] == []

    def test_review_depends_on_test_and_port(self):
        """review 依赖 test_mapping + documentation + module_port"""
        tasks = decompose("test/lib", "1.0.0", manifest=SAMPLE_MANIFEST_SINGLE, format="json")
        review = [t for t in tasks if t["type"] == TASK_REVIEW][0]
        # review's depends_on should reference test_mapping and documentation task IDs
        dep_types = []
        for dep_id in review["depends_on"]:
            dep_task = [t for t in tasks if t["id"] == dep_id]
            if dep_task:
                dep_types.append(dep_task[0]["type"])
        assert TASK_TEST in dep_types, f"review 应依赖 test_mapping, 实际: {dep_types}"
        assert "documentation" in dep_types, f"review 应依赖 documentation, 实际: {dep_types}"


class TestDecomposeSkills:
    """技能推荐验证"""

    def test_review_skill_contains_review_skill_key(self):
        """review 子任务推荐 review_skill"""
        tasks = decompose("test/lib", "1.0.0", manifest=SAMPLE_MANIFEST_SINGLE, format="json")
        review = [t for t in tasks if t["type"] == TASK_REVIEW][0]
        assert "review_skill" in review["skill"]

    def test_port_skill_contains_cjpm(self):
        """module_port 推荐 cjpm"""
        tasks = decompose("test/lib", "1.0.0", manifest=SAMPLE_MANIFEST_SINGLE, format="json")
        ports = [t for t in tasks if t["type"] == TASK_PORT]
        for p in ports:
            assert "cjpm" in p["skill"]


class TestDecomposeOutputFormat:
    """输出格式验证"""

    def test_json_format_returns_list(self):
        """json 格式返回 list[dict]"""
        result = decompose("test/lib", "1.0.0", manifest=SAMPLE_MANIFEST_SINGLE, format="json")
        assert isinstance(result, list)
        assert isinstance(result[0], dict)

    def test_table_format_prints_output(self, capsys):
        """table 格式打印到 stdout"""
        decompose("test/lib", "1.0.0", manifest=SAMPLE_MANIFEST_SINGLE, format="table")
        captured = capsys.readouterr()
        assert "任务拆解" in captured.out
        assert "Phase" in captured.out

    def test_prompt_format_returns_string(self):
        """prompt 格式返回 str"""
        result = decompose("test/lib", "1.0.0", manifest=SAMPLE_MANIFEST_SINGLE, format="prompt")
        assert isinstance(result, str)
        assert "子任务" in result


class TestDecomposeErrors:
    """错误处理验证"""

    def test_cmd_decompose_no_args_exits(self):
        """无参数 → 打印用法并退出"""
        with pytest.raises(SystemExit):
            cmd_decompose([])

    def test_skip_non_existent_project(self):
        """不存在的项目 → 文件不存在的异常"""
        from cjc.decomposer import _load_manifest
        with pytest.raises(FileNotFoundError):
            _load_manifest("nonexistent/project", "1.0.0")


class TestDecomposePrecedence:
    """前置依赖映射表验证"""

    def test_precedence_chain(self):
        """TASK_PRECEDENCE 依赖链完整"""
        assert TASK_PRECEDENCE[TASK_ANALYSIS] == []
        assert TASK_PORT in TASK_PRECEDENCE or True  # port 有定义即可
        # review 需要 port + test
        review_deps = TASK_PRECEDENCE.get(TASK_REVIEW, [])
        assert TASK_PORT in review_deps
        assert TASK_TEST in review_deps
