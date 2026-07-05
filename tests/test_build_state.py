"""tests/test_build_state.py — 构建状态机守卫测试 (P1-c State 模式)"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.build_state import (
    BuildState, ALLOWED_TRANSITIONS,
    transition, is_valid_transition, get_state, _coerce_state,
)


class TestBuildStateEnum:
    """枚举与字符串兼容"""

    def test_str_eq(self):
        """BuildState.BUILDING == 'building' (str 继承)"""
        assert BuildState.BUILDING == "building"
        assert BuildState.SUCCESS == "success"

    def test_all_six_states(self):
        """6 状态与 config.BUILD_STATUS 一致"""
        values = sorted(s.value for s in BuildState)
        assert values == sorted(["built", "building", "failed", "partial", "registered", "success"])


class TestAllowedTransitions:
    """合法转移表"""

    def test_registered_to_building(self):
        assert is_valid_transition("registered", "building")

    def test_building_to_success_or_failed(self):
        assert is_valid_transition("building", "success")
        assert is_valid_transition("building", "failed")
        assert is_valid_transition("building", "partial")

    def test_failed_to_building(self):
        """resume-from 恢复"""
        assert is_valid_transition("failed", "building")

    def test_failed_to_registered(self):
        """rollback"""
        assert is_valid_transition("failed", "registered")

    def test_success_to_built(self):
        assert is_valid_transition("success", "built")

    def test_invalid_building_to_registered(self):
        """building 中回滚是非法 (会丢上下文)"""
        assert not is_valid_transition("building", "registered")

    def test_invalid_unknown_state(self):
        assert not is_valid_transition("unknown", "success")


class TestTransition:
    """transition() 守卫行为"""

    def test_legal_transition(self):
        m = {"build_status": "registered"}
        transition(m, BuildState.BUILDING)
        assert m["build_status"] == "building"

    def test_illegal_transition_raises(self):
        m = {"build_status": "building"}
        with pytest.raises(ValueError, match="非法状态转移"):
            transition(m, BuildState.REGISTERED)

    def test_force_skips_check(self):
        m = {"build_status": "building"}
        transition(m, BuildState.REGISTERED, force=True)
        assert m["build_status"] == "registered"

    def test_records_previous_status(self):
        m = {"build_status": "registered"}
        transition(m, BuildState.BUILDING)
        assert m["previous_status"] == "registered"

    def test_no_overwrite_existing_previous(self):
        """已有 previous_status 不覆盖"""
        m = {"build_status": "registered", "previous_status": "failed"}
        transition(m, BuildState.BUILDING)
        assert m["previous_status"] == "failed"

    def test_unknown_target_raises(self):
        m = {"build_status": "registered"}
        with pytest.raises(ValueError, match="未知构建状态"):
            transition(m, "frobnicate")

    def test_string_target_accepted(self):
        """字符串目标也归一为枚举"""
        m = {"build_status": "registered"}
        transition(m, "building")
        assert m["build_status"] == "building"


class TestGetState:
    """get_state 提取"""

    def test_returns_enum(self):
        m = {"build_status": "success"}
        assert get_state(m) is BuildState.SUCCESS

    def test_default_registered(self):
        """缺省返回 REGISTERED"""
        assert get_state({}) is BuildState.REGISTERED


class TestCoerceState:
    def test_enum_passthrough(self):
        assert _coerce_state(BuildState.FAILED) is BuildState.FAILED

    def test_string_coerced(self):
        assert _coerce_state("failed") is BuildState.FAILED

    def test_invalid_raises(self):
        with pytest.raises(ValueError):
            _coerce_state("nonsense")

    def test_wrong_type_raises(self):
        with pytest.raises(ValueError):
            _coerce_state(123)


class TestIntegration:
    """与 finish/rollback/driver 集成契约"""

    def test_finish_success_flow(self):
        """finish 标记 success: registered→building→success 合法"""
        m = {"build_status": "building"}
        transition(m, BuildState.SUCCESS)
        assert m["build_status"] == "success"

    def test_rollback_force_flow(self):
        """rollback 强写 registered: building→registered 需 force"""
        m = {"build_status": "building"}
        with pytest.raises(ValueError):
            transition(m, BuildState.REGISTERED)
        transition(m, BuildState.REGISTERED, force=True)
        assert m["build_status"] == "registered"

    def test_resume_flow(self):
        """resume-from: failed→building 合法"""
        m = {"build_status": "failed"}
        transition(m, BuildState.BUILDING)
        assert m["build_status"] == "building"
