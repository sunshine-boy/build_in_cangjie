"""tests/test_arch_lint.py — arch-lint 单元测试 (P1-b re-export 改判)"""
import importlib.util
import os
import sys
import pytest

# arch-lint.py 用连字符命名无法常规 import, 用 importlib 加载
_SPEC = importlib.util.spec_from_file_location(
    "arch_lint", os.path.join(os.path.dirname(__file__), '..', 'scripts', 'arch-lint.py')
)
arch_lint = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(arch_lint)


class TestReexportMap:
    """utils re-export 表构建 (P1-b)"""

    def test_reexport_map_built(self):
        """utils re-export 表非空 — 含 io_helpers/http/cmd/security 符号"""
        cjc_dir = os.path.join(os.path.dirname(__file__), '..', 'scripts', 'cjc')
        remap = arch_lint._build_reexport_map(cjc_dir)
        assert remap, "re-export 表不应为空"
        # 关键符号应映射到真实定义模块
        assert remap.get("save_text") == "io_helpers"
        assert remap.get("run_cmd") == "cmd"
        assert remap.get("http_get") == "http"
        assert remap.get("_safe_extractall") == "security"

    def test_reexport_map_symbols_count(self):
        """re-export 符号数 >= 10 (io_helpers 10 + http 3 + cmd 2 + security 1)"""
        cjc_dir = os.path.join(os.path.dirname(__file__), '..', 'scripts', 'cjc')
        remap = arch_lint._build_reexport_map(cjc_dir)
        assert len(remap) >= 10


class TestResolveTarget:
    """re-export 改判逻辑 (P1-b)"""

    def setup_method(self):
        self.remap = {"save_text": "io_helpers", "run_cmd": "cmd", "http_get": "http"}

    def test_pure_reexport_resolved(self):
        """全符号走 re-export → 改判为真实模块"""
        t, was = arch_lint._resolve_target("utils", ["save_text"], self.remap)
        assert t == "io_helpers" and was is True

    def test_mixed_reexport_resolved(self):
        """混合多 re-export 符号 (同源) → 仍改判"""
        t, was = arch_lint._resolve_target(
            "utils", ["save_text", "load_yaml"], {"save_text": "io_helpers", "load_yaml": "io_helpers"}
        )
        assert t == "io_helpers" and was is True

    def test_mixed_targets_not_resolved(self):
        """符号来自多个真实模块 → 不改判 (保留 utils)"""
        t, was = arch_lint._resolve_target(
            "utils", ["save_text", "run_cmd"], self.remap
        )
        assert t == "utils" and was is False

    def test_non_utils_not_resolved(self):
        """target 非 utils → 不改判"""
        t, was = arch_lint._resolve_target("config", ["X"], self.remap)
        assert t == "config" and was is False

    def test_empty_symbols_not_resolved(self):
        """空符号列表 → 不改判"""
        t, was = arch_lint._resolve_target("utils", [], self.remap)
        assert t == "utils" and was is False

    def test_unknown_symbol_not_resolved(self):
        """符号不在 re-export 表 → 不改判 (保留 utils)"""
        t, was = arch_lint._resolve_target("utils", ["unknown_fn"], self.remap)
        assert t == "utils" and was is False


class TestLintIntegration:
    """lint 主流程集成 (P1-b 不破坏现有层级检查)"""

    def test_lint_no_violations(self):
        """当前项目层级依赖干净 (回归保护)"""
        root = os.path.join(os.path.dirname(__file__), '..')
        violations, total, deps = arch_lint.lint(root, verbose=False)
        assert total > 50, "应扫到 50+ 模块"
        assert len(violations) == 0, f"不应有违规: {violations}"
