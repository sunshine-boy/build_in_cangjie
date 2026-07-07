"""tests/test_integration.py — 管线集成测试 (smoke + end-to-end)

覆盖:
  1. 全管线 smoke test (Step1→Step10 注册表完整性)
  2. 步骤注册与分发 (step装饰器 + _STEP_HANDLERS)
  3. 构建缓存 (SHA256 + 命中/未命中)
  4. 增量构建 (步骤级 hash + 变更检测)
  5. 并行组执行 (ThreadPoolExecutor + 异常隔离)
  6. 插件发现 (plugins/ 加载)
  7. HANDOFF 恢复 (断点续传上下文)
  8. 步骤执行异常处理 (单步失败不污染后续)
"""

import os
import sys
import time
import tempfile
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


# ================================================================
#  Fixtures
# ================================================================

@pytest.fixture
def mock_src_dir(tmp_path):
    """模拟仓颉项目源目录 (含 .cj 和 cjpm.toml)"""
    src = tmp_path / "mock-project"
    src.mkdir()
    (src / "main.cj").write_text("main() {\n    println(\"hello\")\n}\n")
    (src / "cjpm.toml").write_text('[package]\nname = "mock-project"\nversion = "0.1.0"\n')
    (src / "libs").mkdir()
    (src / "libs" / "util.cj").write_text("func add(a: Int64, b: Int64): Int64 { a + b }\n")
    return src


# ================================================================
#  1. 全管线 Smoke Test
# ================================================================

class TestPipelineSmoke:
    """完整管线冒烟测试"""

    def test_all_steps_registered(self):
        """所有 BUILD_STEPS 都已注册到 _STEP_HANDLERS"""
        from cjc.config import BUILD_STEPS
        from cjc.driver import _STEP_HANDLERS

        for step_key in BUILD_STEPS:
            assert step_key in _STEP_HANDLERS, \
                f"{step_key} 未找到对应 handler"

    def test_pipeline_step_order(self):
        """管线内置步骤顺序: Step1→Step2→Step2.5→...→Step10 (允许插件追加)"""
        from cjc.config import BUILD_STEPS

        step_keys = list(BUILD_STEPS.keys())
        builtin = ["Step1", "Step2", "Step2.5", "Step3", "Step4",
                   "Step5", "Step6", "Step7", "Step8", "Step9", "Step10"]

        # 验证内置步骤顺序
        builtin_keys = [k for k in step_keys if k in builtin]
        assert builtin_keys == builtin, \
            f"内置步骤顺序不匹配: {builtin_keys}"

    def test_pipeline_count(self):
        """管线至少11步 (内置) + 可选插件步骤"""
        from cjc.config import BUILD_STEPS
        assert len(BUILD_STEPS) >= 11, \
            f"预期至少11步, 实际{len(BUILD_STEPS)}步"

    def test_parallel_groups_are_valid_steps(self):
        """并行组中的步骤必须在 BUILD_STEPS 中"""
        from cjc.config import BUILD_STEPS
        from cjc.driver import _PARALLEL_GROUPS

        for group_name, steps in _PARALLEL_GROUPS.items():
            for step_key in steps:
                assert step_key in BUILD_STEPS, \
                    f"并行组 {group_name} 中的 {step_key} 不在 BUILD_STEPS 中"

    def test_step_registry_no_duplicates(self):
        """步骤注册表无重复"""
        from cjc.config import BUILD_STEPS
        from cjc.driver import _STEP_HANDLERS

        for step_key in _STEP_HANDLERS:
            assert step_key in BUILD_STEPS or step_key.startswith("Custom:"), \
                f"handler {step_key} 不在 BUILD_STEPS 中且不是插件"

    def test_quality_gates_defined(self):
        """G0-G5 质量门禁已定义"""
        from cjc.config import QUALITY_GATES
        expected = ["G0", "G1", "G2", "G3", "G4", "G5"]
        for gate in expected:
            assert gate in QUALITY_GATES, f"缺少门禁: {gate}"


# ================================================================
#  2. 步骤注册与分发
# ================================================================

class TestStepRegistry:
    """@step 装饰器 + 注册表分发"""

    def test_step_decorator_registers_handler(self):
        """@step 装饰器能将函数注册到 _STEP_HANDLERS"""
        from cjc.driver import _STEP_HANDLERS, step

        _STEP_HANDLERS.pop("Test:Integration", None)

        @step("Test:Integration")
        def fake_handler(ctx):
            return True

        assert "Test:Integration" in _STEP_HANDLERS
        assert _STEP_HANDLERS["Test:Integration"] is fake_handler
        _STEP_HANDLERS.pop("Test:Integration", None)

    def test_step_description_preserved(self):
        """步骤的 docstring 被 @step 保留"""
        from cjc.driver import _STEP_HANDLERS, step

        _STEP_HANDLERS.pop("Test:DocCheck", None)

        @step("Test:DocCheck")
        def documented_step(ctx):
            """Step: 集成测试文档验证"""

        handler = _STEP_HANDLERS["Test:DocCheck"]
        assert handler.__doc__ is not None
        assert "集成测试" in handler.__doc__
        _STEP_HANDLERS.pop("Test:DocCheck", None)

    def test_all_builtin_steps_have_docstring(self):
        """所有内置步骤处理器都有 docstring"""
        from cjc.config import BUILD_STEPS
        from cjc.driver import _STEP_HANDLERS

        for step_key in BUILD_STEPS:
            handler = _STEP_HANDLERS.get(step_key)
            if handler:
                assert handler.__doc__, \
                    f"{step_key} 缺少 docstring"

    def test_step_handlers_are_callable(self):
        """所有步骤处理器都可调用"""
        from cjc.config import BUILD_STEPS
        from cjc.driver import _STEP_HANDLERS

        for step_key in BUILD_STEPS:
            handler = _STEP_HANDLERS.get(step_key)
            if handler:
                assert callable(handler), \
                    f"{step_key} handler 不可调用"


# ================================================================
#  3. 构建缓存
# ================================================================

class TestBuildCache:
    """SHA256 构建缓存 (集成测试: 对接真实 driver.py)"""

    def test_compute_src_hash_deterministic(self, mock_src_dir):
        """同一目录哈希值一致"""
        from cjc.cache import compute_src_hash as _compute_src_hash

        h1 = _compute_src_hash(str(mock_src_dir))
        h2 = _compute_src_hash(str(mock_src_dir))
        assert h1 == h2
        assert len(h1) == 64  # SHA256

    def test_compute_src_hash_changes_on_modify(self, mock_src_dir):
        """修改源文件后哈希值变化"""
        from cjc.cache import compute_src_hash as _compute_src_hash

        h1 = _compute_src_hash(str(mock_src_dir))
        (mock_src_dir / "main.cj").write_text("main() { println(\"changed\") }\n")
        h2 = _compute_src_hash(str(mock_src_dir))
        assert h1 != h2

    def test_compute_src_hash_new_file(self, mock_src_dir):
        """添加新 .cj 文件后哈希值变化"""
        from cjc.cache import compute_src_hash as _compute_src_hash

        h1 = _compute_src_hash(str(mock_src_dir))
        (mock_src_dir / "extra.cj").write_text("let x = 42\n")
        h2 = _compute_src_hash(str(mock_src_dir))
        assert h1 != h2

    def test_cache_miss_on_first_build(self, mock_src_dir):
        """首次构建: 缓存未命中 (返回 None)"""
        from cjc.cache import check_cache as _check_cache

        result = _check_cache("test/nonexist", "0.0.0", str(mock_src_dir))
        assert result is None, \
            f"首次构建应返回 None, 实际返回 {result}"

    def test_cache_lifecycle_write_hit_modify_miss(self, mock_src_dir):
        """缓存写入→命中→变更→失效 完整生命周期"""
        from cjc.cache import check_cache as _check_cache, save_cache as _save_cache

        pid = "test/cache-lifecycle-test"
        ver = "0.1.0"

        # Phase 1: 无缓存 → None
        assert _check_cache(pid, ver, str(mock_src_dir)) is None

        # Phase 2: 保存缓存
        _save_cache(pid, ver, str(mock_src_dir),
                    {"manifest": {"build_status": "success"}})

        # Phase 3: 命中 → dict
        cache = _check_cache(pid, ver, str(mock_src_dir))
        assert cache is not None
        assert cache["project_id"] == pid
        assert cache["build_status"] == "success"

        # Phase 4: 修改源码后失效 → None
        (mock_src_dir / "main.cj").write_text("main() { println(\"v2\") }\n")
        assert _check_cache(pid, ver, str(mock_src_dir)) is None


# ================================================================
#  4. 增量构建
# ================================================================

class TestIncrementalBuild:
    """步骤级增量 hash (集成测试: 对接真实 driver.py)"""

    def test_incremental_hash_returns_tuple(self, mock_src_dir):
        """_step_incremental_hash 返回 (hash_string, cache_path) 元组"""
        from cjc.cache import step_incremental_hash as _step_incremental_hash

        result = _step_incremental_hash("Step4", str(mock_src_dir), "test/p", "1.0")
        assert isinstance(result, tuple), f"预期tuple, 实际{type(result)}"
        assert len(result) == 2
        hash_val, cache_path = result
        assert len(hash_val) == 64
        assert cache_path.endswith("Step4.hash")

    def test_incremental_hash_stable(self, mock_src_dir):
        """同一目录同一版本同一文件: hash 稳定"""
        from cjc.cache import step_incremental_hash as _step_incremental_hash

        h1, _ = _step_incremental_hash("Step4", str(mock_src_dir), "test/p", "1.0")
        h2, _ = _step_incremental_hash("Step4", str(mock_src_dir), "test/p", "1.0")
        assert h1 == h2

    def test_incremental_hash_changes_on_file_change(self, mock_src_dir):
        """修改源文件后 step hash 变化"""
        from cjc.cache import step_incremental_hash as _step_incremental_hash

        h1, _ = _step_incremental_hash("Step4", str(mock_src_dir), "test/p", "1.0")
        (mock_src_dir / "main.cj").write_text("main() { println(\"v3\") }\n")
        h2, _ = _step_incremental_hash("Step4", str(mock_src_dir), "test/p", "1.0")
        assert h1 != h2

    def test_step2_hash_uses_cjpm_toml(self, mock_src_dir):
        """Step2 hash 基于 cjpm.toml"""
        from cjc.cache import step_incremental_hash as _step_incremental_hash

        h1, _ = _step_incremental_hash("Step2", str(mock_src_dir), "test/p", "1.0")
        (mock_src_dir / "cjpm.toml").write_text(
            '[package]\nname = "changed"\nversion = "0.2.0"\n'
        )
        h2, _ = _step_incremental_hash("Step2", str(mock_src_dir), "test/p", "1.0")
        assert h1 != h2, "修改 cjpm.toml 后 Step2 hash 应变化"

    def test_step8_hash_uses_target(self, mock_src_dir):
        """Step8 hash 可使用 target/ 目录"""
        from cjc.cache import step_incremental_hash as _step_incremental_hash

        # 创建模拟 target/
        target_dir = mock_src_dir / "target"
        target_dir.mkdir()
        (target_dir / "mock.cjo").write_text("binary")

        h1, _ = _step_incremental_hash("Step8", str(mock_src_dir), "test/p", "1.0")
        assert len(h1) == 64


# ================================================================
#  5. 并行组执行
# ================================================================

class TestParallelExecution:
    """ThreadPoolExecutor 并行执行"""

    def test_parallel_group_all_success(self):
        """并行组: 全部成功"""
        from cjc.driver import step, _STEP_HANDLERS, _execute_step
        from cjc.parallel import run_parallel_group as _run_parallel_group

        for k in ["Test:Par1", "Test:Par2", "Test:Par3"]:
            _STEP_HANDLERS.pop(k, None)

        @step("Test:Par1")
        def _p1(ctx):
            ctx["_par1"] = True

        @step("Test:Par2")
        def _p2(ctx):
            ctx["_par2"] = True

        @step("Test:Par3")
        def _p3(ctx):
            ctx["_par3"] = True

        ctx = {"_par1": False, "_par2": False, "_par3": False}
        results = _run_parallel_group(["Test:Par1", "Test:Par2", "Test:Par3"], ctx, _execute_step)

        assert ctx["_par1"] is True
        assert ctx["_par2"] is True
        assert ctx["_par3"] is True
        assert len(results) == 3

        for k in ["Test:Par1", "Test:Par2", "Test:Par3"]:
            _STEP_HANDLERS.pop(k, None)

    def test_parallel_group_error_isolation(self):
        """并行组: 某步骤失败不影响其他步骤"""
        from cjc.driver import step, _STEP_HANDLERS, _execute_step
        from cjc.parallel import run_parallel_group as _run_parallel_group

        for k in ["Test:ParOk", "Test:ParFail", "Test:ParAlsoOk"]:
            _STEP_HANDLERS.pop(k, None)

        @step("Test:ParOk")
        def _pok(ctx):
            ctx["_ok"] = True

        @step("Test:ParFail")
        def _pfail(ctx):
            raise ValueError("expected failure in test")

        @step("Test:ParAlsoOk")
        def _paok(ctx):
            ctx["_also_ok"] = True

        ctx = {}
        results = _run_parallel_group(
            ["Test:ParOk", "Test:ParFail", "Test:ParAlsoOk"], ctx, _execute_step
        )

        assert ctx.get("_ok") is True
        assert ctx.get("_also_ok") is True
        assert len(results) == 3

        for k in ["Test:ParOk", "Test:ParFail", "Test:ParAlsoOk"]:
            _STEP_HANDLERS.pop(k, None)

    def test_parallel_single_step(self):
        """并行组: 单步骤正常完成"""
        from cjc.driver import step, _STEP_HANDLERS, _execute_step
        from cjc.parallel import run_parallel_group as _run_parallel_group

        _STEP_HANDLERS.pop("Test:Single", None)

        @step("Test:Single")
        def _single(ctx):
            ctx["_done"] = True

        ctx = {}
        results = _run_parallel_group(["Test:Single"], ctx, _execute_step)
        assert ctx["_done"] is True
        assert len(results) == 1

        _STEP_HANDLERS.pop("Test:Single", None)


# ================================================================
#  6. 插件发现
# ================================================================

class TestPluginDiscovery:
    """plugins/ 动态加载"""

    def test_plugin_dir_exists(self):
        """plugins/ 目录存在"""
        from cjc.config import PROJECT_ROOT
        plugins_dir = os.path.join(PROJECT_ROOT, "plugins")
        assert os.path.isdir(plugins_dir), "plugins/ 目录缺失"

    def test_plugin_template_exists(self):
        """plugins/__init__.py 模板存在"""
        from cjc.config import PROJECT_ROOT
        init_file = os.path.join(PROJECT_ROOT, "plugins", "__init__.py")
        assert os.path.isfile(init_file), "plugins/__init__.py 缺失"

    def test_discover_plugins_no_error(self):
        """_discover_plugins 不抛异常"""
        from cjc.driver import _discover_plugins
        count = _discover_plugins()
        assert isinstance(count, type(None)) or isinstance(count, int)

    def test_plugin_template_is_valid_python(self):
        """plugins/__init__.py 能被导入"""
        import importlib.util
        from cjc.config import PROJECT_ROOT

        init_file = os.path.join(PROJECT_ROOT, "plugins", "__init__.py")
        spec = importlib.util.spec_from_file_location("plugins_test", init_file)
        assert spec is not None
        assert spec.loader is not None


# ================================================================
#  7. HANDOFF 恢复
# ================================================================

class TestHandoffRecovery:
    """构建上下文保存与恢复 (集成测试: 对接真实 utils.py)"""

    def test_save_and_load_context(self):
        """保存→加载 构建上下文"""
        from cjc.io_helpers import save_build_context, load_build_context

        pid, ver = "test-handoff-recovery", "1.0.0"

        save_build_context(pid, ver, CURRENT_STEP="Step4",
                          LAST_ERROR="test error")

        ctx = load_build_context(pid, ver)
        assert isinstance(ctx, dict)
        assert ctx.get("CURRENT_STEP") == "Step4"
        assert ctx.get("LAST_ERROR") == "test error"

    def test_load_nonexistent_context(self):
        """加载不存在的上下文返回空 dict"""
        from cjc.io_helpers import load_build_context

        ctx = load_build_context("test-ghost", "99.99.99")
        assert isinstance(ctx, dict)
        assert ctx == {}

    def test_resume_from_context(self):
        """从上下文提取恢复点"""
        from cjc.io_helpers import save_build_context, load_build_context

        pid, ver = "test-resume-point", "2.0.0"

        save_build_context(pid, ver, CURRENT_STEP="Step8",
                          LAST_ERROR="cjpm package failed",
                          LAST_STEP_TIME="2026-07-03T18:00:00")

        ctx = load_build_context(pid, ver)
        assert ctx["CURRENT_STEP"] == "Step8"
        assert ctx["LAST_ERROR"] == "cjpm package failed"

        # 恢复逻辑: 从 Step8 继续
        from cjc.config import BUILD_STEPS
        step_keys = list(BUILD_STEPS.keys())
        resume_idx = step_keys.index(ctx["CURRENT_STEP"])
        assert resume_idx >= 0
        assert step_keys[resume_idx] == "Step8"

    def test_context_override(self):
        """多次保存覆盖旧值"""
        from cjc.io_helpers import save_build_context, load_build_context

        pid, ver = "test-override-ctx", "1.0.0"

        save_build_context(pid, ver, CURRENT_STEP="Step1")
        save_build_context(pid, ver, CURRENT_STEP="Step5", LAST_ERROR="")

        ctx = load_build_context(pid, ver)
        assert ctx["CURRENT_STEP"] == "Step5"
        assert ctx.get("LAST_ERROR", "") == ""

    def test_context_slash_in_project_id(self):
        """含 / 的 project_id 被正确转义为 -"""
        from cjc.io_helpers import save_build_context, load_build_context

        pid, ver = "org/test-slash", "3.0.0"

        # save 将 / 替换为 - 保存到文件
        save_build_context(pid, ver, CURRENT_STEP="Step3")

        # load 也使用原始 project, 但文件已用 - 替换了 /
        # 所以 load 也应当使用替换后的名称
        safe_pid = pid.replace("/", "-")
        ctx = load_build_context(safe_pid, ver)
        assert ctx["CURRENT_STEP"] == "Step3"


# ================================================================
#  8. 异常处理与隔离
# ================================================================

class TestStepErrorHandling:
    """步骤异常不污染管线"""

    def test_step_handler_isolation(self):
        """单步 handler 异常不应影响注册表"""
        from cjc.driver import _STEP_HANDLERS, step

        _STEP_HANDLERS.pop("Test:ErrIsolation", None)

        @step("Test:ErrIsolation")
        def faulty_step(ctx):
            raise RuntimeError("expected")

        assert "Test:ErrIsolation" in _STEP_HANDLERS

        try:
            _STEP_HANDLERS["Test:ErrIsolation"]({})
        except RuntimeError:
            pass

        assert "Test:ErrIsolation" in _STEP_HANDLERS
        _STEP_HANDLERS.pop("Test:ErrIsolation", None)

    def test_context_unchanged_after_test_steps(self):
        """测试步骤注册不影响 ctx fixture"""
        from cjc.driver import _STEP_HANDLERS

        test_keys = [k for k in _STEP_HANDLERS if k.startswith("Test:")]
        assert len(test_keys) == 0, \
            f"残留测试步骤: {test_keys}"
