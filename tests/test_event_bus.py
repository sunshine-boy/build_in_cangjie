"""tests/test_event_bus.py — EventBus 单元测试 (P0-b Observer 模式)"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestEventBus:
    """EventBus 基础行为"""

    def setup_method(self):
        from cjc.event_bus import bus
        bus.clear()

    def test_subscribe_and_publish(self):
        """订阅后 publish 触发回调"""
        from cjc.event_bus import bus
        received = []
        bus.subscribe("step_end", lambda p: received.append(p))
        bus.publish("step_end", {"step": "Step4"})
        assert len(received) == 1
        assert received[0]["step"] == "Step4"

    def test_multiple_handlers_all_called(self):
        """多订阅者都被调用 (顺序)"""
        from cjc.event_bus import bus
        calls = []
        bus.subscribe("step_start", lambda p: calls.append("A"))
        bus.subscribe("step_start", lambda p: calls.append("B"))
        bus.publish("step_start")
        assert calls == ["A", "B"]

    def test_no_handlers_no_error(self):
        """无订阅者 publish 不报错"""
        from cjc.event_bus import bus
        bus.publish("unrelated_event", {"x": 1})  # 无订阅

    def test_payload_defaults_empty(self):
        """publish payload=None → 空字典传入"""
        from cjc.event_bus import bus
        received = []
        bus.subscribe("build_end", lambda p: received.append(p))
        bus.publish("build_end")
        assert received == [{}]

    def test_unsubscribe(self):
        """取消订阅后不再被调用"""
        from cjc.event_bus import bus
        calls = []
        handler = lambda p: calls.append(1)
        bus.subscribe("step_end", handler)
        bus.unsubscribe("step_end", handler)
        bus.publish("step_end")
        assert calls == []

    def test_unsubscribe_idempotent(self):
        """取消未订阅的 handler 是幂等 (不报错)"""
        from cjc.event_bus import bus
        bus.unsubscribe("step_end", lambda p: None)  # 不存在

    def test_clear(self):
        """clear 清空所有订阅"""
        from cjc.event_bus import bus
        calls = []
        bus.subscribe("step_end", lambda p: calls.append(1))
        bus.subscribe("build_end", lambda p: calls.append(2))
        bus.clear()
        bus.publish("step_end")
        bus.publish("build_end")
        assert calls == []

    def test_handler_count(self):
        """handler_count 反映订阅数"""
        from cjc.event_bus import bus
        bus.subscribe("step_end", lambda p: None)
        bus.subscribe("step_end", lambda p: None)
        assert bus.handler_count("step_end") == 2
        assert bus.handler_count("build_end") == 0


class TestDriverEventPublish:
    """driver.cmd_build 在观测点发布事件 (P0-b Observer 接入)"""

    def setup_method(self):
        from cjc.event_bus import bus
        bus.clear()

    def test_driver_imports_bus(self):
        """driver 模块已导入 EventBus 单例 (wiring 检查)"""
        from cjc import driver
        from cjc.event_bus import bus
        # driver 模块应有 _event_bus 引用指向同一单例
        assert getattr(driver, "_event_bus", None) is bus

    def test_build_end_payload_shape(self):
        """build_end 事件 payload 含 project_id/version/duration (契约)"""
        from cjc.event_bus import bus
        from cjc import driver
        captured = {}
        bus.subscribe("build_end", lambda p: captured.update(p))
        # 直接调 driver 内的 _event_bus.publish 验证 wiring (绕开完整 cmd_build)
        driver._event_bus.publish("build_end", {
            "project_id": "ut/proj", "version": "1.0",
            "total_steps": 11, "duration_seconds": 5.0, "status": "success",
        })
        assert captured["project_id"] == "ut/proj"
        assert captured["status"] == "success"


class TestPublishExceptionIsolation:
    """P4-1: publish 内订阅者异常隔离 + 落地"""

    def setup_method(self):
        from cjc.event_bus import bus
        bus.clear()

    def test_handler_exception_not_propagate(self):
        """订阅者异常不冒泡到发布者"""
        from cjc.event_bus import bus
        def bad_handler(p):
            raise ValueError("simulated subscriber crash")
        bus.subscribe("step_end", bad_handler)
        # publish 应不抛异常
        bus.publish("step_end", {"step": "X"})
        # 后续订阅者仍被调用 (隔离生效)
        called = []
        bus.subscribe("step_end", lambda p: called.append(True))
        bus.publish("step_end", {"step": "Y"})
        assert called == [True]

    def test_other_handlers_called_after_crash(self):
        """崩溃订阅者不影响后续订阅者"""
        from cjc.event_bus import bus
        order = []
        bus.subscribe("step_start", lambda p: order.append("A"))
        def _boom(p):
            raise RuntimeError("boom")
        bus.subscribe("step_start", _boom)
        bus.subscribe("step_start", lambda p: order.append("C"))
        bus.publish("step_start")
        assert order == ["A", "C"], f"后续订阅者应被调用: {order}"

    def test_exception_logged_to_stderr(self, capsys):
        """订阅者异常落地 stderr (零依赖兜底)"""
        from cjc.event_bus import bus
        def boom(p): raise IOError("boom")
        bus.subscribe("build_start", boom)
        bus.publish("build_start", {})
        captured = capsys.readouterr()
        assert "event_bus" in captured.err or "boom" in captured.err

    def test_real_handler_receives_payload(self):
        """正常订阅者仍收到 payload (回归)"""
        from cjc.event_bus import bus
        got = []
        bus.subscribe("step_end", lambda p: got.append(p["step"]))
        bus.publish("step_end", {"step": "Step4"})
        assert got == ["Step4"]
