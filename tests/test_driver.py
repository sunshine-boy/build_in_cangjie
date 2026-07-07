"""tests/test_driver.py — 驱动引擎测试"""
import os
import sys
import pytest

# 测试模块独立，不实际执行 cjpm build
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestStepRegistration:
    """步骤注册表测试"""
    
    def test_builtin_steps_registered(self):
        """内置步骤已注册"""
        from cjc.driver import _STEP_HANDLERS
        for step in ["Step1", "Step2", "Step2.5", "Step3", "Step4", "Step5",
                     "Step6", "Step7", "Step8", "Step9", "Step10"]:
            assert step in _STEP_HANDLERS, f"{step} should be registered"
    
    def test_step_handlers_are_callable(self):
        """所有步骤处理器可调用"""
        from cjc.driver import _STEP_HANDLERS
        for key, handler in _STEP_HANDLERS.items():
            assert callable(handler), f"{key} handler should be callable"
    
    def test_parallel_groups_valid(self):
        """并行组中的步骤已注册"""
        from cjc.driver import _PARALLEL_GROUPS, _STEP_HANDLERS
        for group_name, group_keys in _PARALLEL_GROUPS.items():
            for key in group_keys:
                assert key in _STEP_HANDLERS, f"{key} in {group_name} should be registered"


class TestCacheFunctions:
    """缓存函数测试"""
    
    def test_compute_src_hash_empty(self):
        """空目录返回None"""
        from cjc.cache import compute_src_hash as _compute_src_hash
        result = _compute_src_hash("/nonexistent/path")
        assert result is None
    
    def test_compute_src_hash_files(self, tmp_path):
        """有文件时返回有效hash"""
        from cjc.cache import compute_src_hash as _compute_src_hash
        # 创建测试文件
        src = tmp_path / "test.cj"
        src.write_text("func main() {}")
        toml = tmp_path / "cjpm.toml"
        toml.write_text('[package]\nname="test"')
        
        result = _compute_src_hash(str(tmp_path))
        assert result is not None
        assert len(result) == 64  # SHA256
    
    def test_hash_deterministic(self, tmp_path):
        """相同内容产生相同hash"""
        from cjc.cache import compute_src_hash as _compute_src_hash
        src = tmp_path / "test.cj"
        src.write_text("let x = 1")
        
        h1 = _compute_src_hash(str(tmp_path))
        h2 = _compute_src_hash(str(tmp_path))
        assert h1 == h2
    
    def test_hash_different_content(self, tmp_path):
        """不同内容产生不同hash"""
        from cjc.cache import compute_src_hash as _compute_src_hash
        src1 = tmp_path / "a.cj"
        src1.write_text("let a = 1")
        
        h1 = _compute_src_hash(str(tmp_path))
        
        # 修改文件
        src2 = tmp_path / "b.cj"
        src2.write_text("let b = 2")
        
        h2 = _compute_src_hash(str(tmp_path))
        assert h1 != h2


class TestIncrementalBuild:
    """增量构建测试"""
    
    def test_step_incremental_hash(self, tmp_path):
        """步骤增量hash"""
        from cjc.cache import step_incremental_hash as _step_incremental_hash
        
        # 创建源码
        src = tmp_path / "test.cj"
        src.write_text("func main() {}")
        
        h, cache = _step_incremental_hash("Step4", str(tmp_path), "test/p", "1.0")
        assert h is not None
        assert len(h) == 64
    
    def test_incremental_detection(self, tmp_path):
        """增量检测"""
        import hashlib
        from cjc.cache import (check_step_incremental as _check_step_incremental,
                      save_step_incremental as _save_step_incremental)
        
        # 使用唯一project ID避免与其他测试冲突
        pid = f"test-{hashlib.md5(str(tmp_path).encode()).hexdigest()[:8]}"
        
        src = tmp_path / "test.cj"
        src.write_text("let x = 1")
        
        # 首次检查: 无缓存
        assert not _check_step_incremental("Step4", str(tmp_path), pid, "1.0")
        
        # 保存缓存
        _save_step_incremental("Step4", str(tmp_path), pid, "1.0")
        
        # 二次检查: 有缓存且未变更
        assert _check_step_incremental("Step4", str(tmp_path), pid, "1.0")
        
        # 修改文件后: 缓存失效
        src.write_text("let x = 2")
        assert not _check_step_incremental("Step4", str(tmp_path), pid, "1.0")


class TestPluginDiscovery:
    """插件系统测试"""

    def test_discover_plugins(self):
        """_discover_plugins 返回插件发现数 (int 或 None)"""
        from cjc.driver import _discover_plugins
        result = _discover_plugins()
        assert isinstance(result, int) or result is None


class TestStepDecoratorConflict:
    """@step 装饰器冲突检测 (D1 设计模式合规性)"""

    def test_normal_register(self):
        """正常注册: key 未冲突 → 写入 _STEP_HANDLERS"""
        from cjc import driver
        driver._STEP_HANDLERS.pop("UT_Step", None)
        @driver.step("UT_Step")
        def fn(ctx): pass
        assert "UT_Step" in driver._STEP_HANDLERS
        driver._STEP_HANDLERS.pop("UT_Step", None)

    def test_duplicate_register_raises(self):
        """冲突注册: 同 key 重复 → RuntimeError 防静默覆盖"""
        from cjc import driver
        driver._STEP_HANDLERS.pop("UT_Step", None)
        @driver.step("UT_Step")
        def fn1(ctx): pass
        with pytest.raises(RuntimeError, match="已注册"):
            @driver.step("UT_Step")
            def fn2(ctx): pass
        driver._STEP_HANDLERS.pop("UT_Step", None)


class TestRegisterStepExplicit:
    """_register_step 显式注册入口 (P2-c Registry 合规性)"""

    def test_explicit_register(self):
        """_register_step 显式写入注册表"""
        from cjc import driver
        driver._STEP_HANDLERS.pop("UT_Explicit", None)
        def fn(ctx): pass
        driver._register_step("UT_Explicit", fn)
        assert "UT_Explicit" in driver._STEP_HANDLERS
        assert driver._STEP_HANDLERS["UT_Explicit"] is fn
        driver._STEP_HANDLERS.pop("UT_Explicit", None)

    def test_explicit_register_conflict_raises(self):
        """显式注册冲突 → RuntimeError (与装饰器同守卫)"""
        from cjc import driver
        driver._STEP_HANDLERS.pop("UT_Explicit", None)
        def fn1(ctx): pass
        def fn2(ctx): pass
        driver._register_step("UT_Explicit", fn1)
        with pytest.raises(RuntimeError, match="已注册"):
            driver._register_step("UT_Explicit", fn2)
        driver._STEP_HANDLERS.pop("UT_Explicit", None)

    def test_decorator_delegates_to_register(self):
        """@step 装饰器内部转调 _register_step (同一守卫)"""
        from cjc import driver
        driver._STEP_HANDLERS.pop("UT_Delegate", None)
        @driver.step("UT_Delegate")
        def fn(ctx): pass
        # 应已通过 _register_step 写入
        assert "UT_Delegate" in driver._STEP_HANDLERS
        # 显式重复注册应同守卫抛错
        with pytest.raises(RuntimeError):
            driver._register_step("UT_Delegate", fn)
        driver._STEP_HANDLERS.pop("UT_Delegate", None)


class TestExecuteStepFailFast:
    """_execute_step fail-fast 行为 (P0-a Registry 合规性)"""

    def test_unknown_step_raises(self):
        """未知 step_key → LookupError, 不静默 WARN 跳过"""
        from cjc import driver
        with pytest.raises(LookupError, match="未知步骤"):
            driver._execute_step("UT_UnknownStep", {})

    def test_empty_registry_raises(self):
        """注册表为空 → LookupError, 防静默降级"""
        from cjc import driver
        saved = dict(driver._STEP_HANDLERS)
        try:
            driver._STEP_HANDLERS.clear()
            with pytest.raises(LookupError, match="注册表为空"):
                driver._execute_step("Step1", {})
        finally:
            driver._STEP_HANDLERS.update(saved)
