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
        """utils re-export 表构建 (P3-3 后 utils 删纯候补 re-export 块)

        P3-3: utils 删纯候补 re-export 块 (io_helpers/http/cmd/security 的函数)。
        utils 内部仍可 import 这些模块的符号供自己使用 (如 log_json 用
        atomic_append_jsonl), arch-lint 的 _build_reexport_map 用 AST 扫所有
        import 节点含函数体内延迟 import, 故会扫到 utils 真实使用的符号。

        本用例守 utils 不再纯候补中转 io_helpers/http/cmd/security 的函数:
        save_text/load_yaml/run_cmd/http_get/_safe_extractall 等不应在 map 中。
        """
        cjc_dir = os.path.join(os.path.dirname(__file__), '..', 'scripts', 'cjc')
        remap = arch_lint._build_reexport_map(cjc_dir)
        # P3-3 后不应存在的纯候补符号 (io_helpers/http/cmd/security 的导出函数)
        pure_reexport = {"save_text", "load_yaml", "save_yaml", "load_json",
                         "save_json", "load_text", "_ctx_file_path",
                         "load_build_context", "save_build_context",
                         "http_get", "http_put", "http_head",
                         "run_cmd", "check_tool",
                         "_safe_extractall", "_compute_sha256", "_format_size"}
        leaked = pure_reexport & set(remap.keys())
        assert not leaked, f"utils 不应纯候补中转这些符号: {leaked}, 实测 remap: {remap}"

    def test_reexport_map_symbols_count(self):
        """P3-3 后 utils re-export 表仅含 utils 真实使用的符号 (非纯候补)

        atomic_append_jsonl 是 log_json 内部使用, 属合理残留; 数量应远小于
        O2 拆分期的 16+ 纯候补符号 (io_helpers 10 + http 3 + cmd 2 + security 1)。
        """
        cjc_dir = os.path.join(os.path.dirname(__file__), '..', 'scripts', 'cjc')
        remap = arch_lint._build_reexport_map(cjc_dir)
        # utils 真实使用的符号集 (log_json 用 atomic_append_jsonl) 应为唯一合理残留
        assert len(remap) <= 1, f"utils re-export 表应至多含 1 真实使用符号, 实测: {remap}"
        if remap:
            assert "atomic_append_jsonl" in remap, f"仅 atomic_append_jsonl 可残留, 实测: {remap}"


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
        """当前项目层级依赖干净 (回归保护)

        P1-3 后: L0 工具层内部环被新增硬检查检出, 属已声明的残留
        (见 PROJECT_REVIEW §2.1, llm_service 函数体内延迟 import 触发的延迟环)
        本用例过滤 L0-cycle 后断言零跨层违规, 不掩盖真实回归
        """
        root = os.path.join(os.path.dirname(__file__), '..')
        violations, total, deps = arch_lint.lint(root, verbose=False)
        assert total > 50, "应扫到 50+ 模块"
        # L0-cycle 是已声明残留, 不算回归; oversized 是拆分阶段1铺路门禁, 不算回归
        critical = [v for v in violations if v[0] != "L0-cycle"
                    and not str(v[0]).startswith("oversized:")]
        assert len(critical) == 0, f"不应有跨层违规: {critical}"
        # L0-cycle 至多 1 处 (config↔llm_service 延迟环, 已声明)
        l0_cycles = [v for v in violations if v[0] == "L0-cycle"]
        assert len(l0_cycles) <= 1, f"L0 环应至多 1 处: {l0_cycles}"
        # oversized 是拆分阶段1门禁, 当前会检出 port/kg_cluster 等 >400L 文件
        # (下一会话机械拆分后即合规); 本用例守门禁已就位, 不强制零 oversized
        oversized = [v for v in violations if str(v[0]).startswith("oversized:")]
        assert all("L > 400" in v[2] for v in oversized), f"门禁阈值应为 400: {oversized}"


class TestLayerAnnotations:
    """P3-b: 模块顶部 # arch-layer: LN 就近声明"""

    def test_load_annotations_finds_marked(self):
        """扫到的就近声明含 event_bus / build_state (L0)"""
        root = os.path.join(os.path.dirname(__file__), '..')
        cjc_dir = os.path.join(root, 'scripts', 'cjc')
        steps_dir = os.path.join(cjc_dir, 'steps')
        anns = arch_lint._load_layer_annotations(cjc_dir, steps_dir)
        assert "event_bus" in anns, "event_bus 顶部应标注 # arch-layer: L0"
        assert anns["event_bus"] == 0
        assert "build_state" in anns
        assert anns["build_state"] == 0

    def test_annotation_cache_precedence(self):
        """_layer_for_file 优先就近声明 兜底集中表"""
        arch_lint._LAYER_ANNOTATIONS["ut_mock"] = 1  # 声明 L1
        try:
            assert arch_lint._layer_for_file("ut_mock", False) == 1
        finally:
            arch_lint._LAYER_ANNOTATIONS.pop("ut_mock", None)

    def test_annotation_fallback_to_central(self):
        """无就近声明 → 兜底 _layer 集中表 (config 应 L0)"""
        arch_lint._LAYER_ANNOTATIONS.clear()
        assert arch_lint._layer_for_file("config", False) == 0
        # 恢复项目实际就近声明供后续测试
        root = os.path.join(os.path.dirname(__file__), '..')
        cjc_dir = os.path.join(root, 'scripts', 'cjc')
        steps_dir = os.path.join(cjc_dir, 'steps')
        arch_lint._LAYER_ANNOTATIONS.update(arch_lint._load_layer_annotations(cjc_dir, steps_dir))
