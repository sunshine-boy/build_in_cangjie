# arch-layer: L0
"""
cjc/event_bus.py — 构建事件总线 (Observer 模式)
==============================================

P0-b 设计模式修复: 观测层 (dashboard/live_server) 当前靠轮询 build_context
文件, 延迟 + 数据竞争隐患。本模块提供轻量同步 EventBus, driver 在 step_start /
step_end / step_error / build_end 时发布事件, 观测模块订阅即可实时响应。

设计取舍:
  - 同步阻塞 publish (P4-1 改): 订阅者异常在内部隔离 + 落地, 不冒泡到发布者。
    无需订阅者自包裹 try/except — 新增订阅者零风险。
  - 无第三方依赖, 单进程内有效。跨进程观测仍需文件落盘 (log_json 已承担)。
  - 线程安全: subscribe/publish 都在 GIL 下操作 list, 复制后迭代避免并发修改。

层级归属: L0 公共底座 (仅依赖标准库, 允许全向被依赖)
事件类型: build_start / step_start / step_end / step_error / build_end

用法:
    from .event_bus import bus
    bus.subscribe("step_end", my_handler)        # 订阅
    bus.publish("step_end", {"step": "Step4"})   # 发布
"""
import threading
from collections import defaultdict


class EventBus:
    """轻量同步事件总线 (Observer 模式)

    线程安全: 内部用 Lock 保护订阅表, publish 时复制订阅者列表迭代,
    避免订阅/发布并发修改列表。
    """

    def __init__(self):
        self._handlers = defaultdict(list)  # {event_type: [handler_fn]}
        self._lock = threading.Lock()

    def subscribe(self, event_type, handler):
        """订阅事件

        Args:
            event_type: 事件类型字符串 (如 "step_end")
            handler: 回调函数 signature(event: dict) -> None
        """
        with self._lock:
            self._handlers[event_type].append(handler)

    def unsubscribe(self, event_type, handler):
        """取消订阅 (幂等: handler 不存在则无操作)"""
        with self._lock:
            handlers = self._handlers.get(event_type, [])
            if handler in handlers:
                handlers.remove(handler)

    def publish(self, event_type, payload=None):
        """同步发布事件

        P4-1 Observer 健壮性: 订阅者异常在内部隔离 + 落地, 不冒泡到发布者。
        此前靠订阅者自包裹 try/except 防护, 新增订阅者若忘加会影响构建主流程;
        现改为 publish 内 per-handler try/except, 异常落地 stderr + log_json,
        发布者零风险。

        Args:
            event_type: 事件类型字符串
            payload: 事件载荷 dict (建议含 timestamp/project_id/step 等字段)
        """
        with self._lock:
            handlers = list(self._handlers.get(event_type, []))
        for h in handlers:
            try:
                h(payload or {})
            except Exception as e:
                # 隔离冒泡: 落地 + stderr, 不影响其他订阅者与发布者主流程
                _log_dispatch_error(event_type, h, e)

    def clear(self):
        """清空所有订阅 (测试用)"""
        with self._lock:
            self._handlers.clear()

    def handler_count(self, event_type):
        """返回指定事件类型的订阅者数 (测试/诊断用)"""
        with self._lock:
            return len(self._handlers.get(event_type, []))


def _log_dispatch_error(event_type, handler, exc):
    """落地订阅者异常 (P4-1)

    零依赖策略: L0 叶节点不应依赖 L2 utils.log_json (会破分层纯净),
    故用标准库 sys.stderr 落地 + 可选 log_json 委托 (运行时 lazy import,
    仅当 utils 已加载时委派, 否降级 stderr)。env CJC_JSON_LOG=1 时 log_json
    会同时写 jsonl 文件。
    """
    import sys
    name = getattr(handler, "__name__", repr(handler))
    sys.stderr.write(f"[event_bus] 订阅者异常 ({event_type}/{name}): {exc}\n")
    # 委派结构化日志 (若 utils 已加载; L0→L2 lazy 不破分层, 仅运行时耦)
    try:
        from .utils import log_json
        log_json("event_bus_warn", {
            "event": event_type, "handler": name, "error": str(exc),
        })
    except ImportError:
        pass  # utils 未加载 (测试环境) — stderr 落地已足够


# 进程内单例 — 所有模块共享同一总线
bus = EventBus()
