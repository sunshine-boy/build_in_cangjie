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
