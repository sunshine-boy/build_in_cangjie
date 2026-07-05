"""
cjc/parallel.py - 步骤并行执行
==============================

从 driver.py 拆出，负责:
  - 可并行步骤组的定义 (_PARALLEL_GROUPS)
  - ThreadPoolExecutor 并行调度 (run_parallel_group)
  - 安全步骤执行包装 (execute_step_safe，捕获 SystemExit/Exception)

依赖注入设计:
  parallel.py 需要调用 driver._execute_step，但 driver.py 又要调用
  parallel.run_parallel_group —— 为避免循环导入，execute_step_fn
  作为参数从 driver 注入。
"""

import os
import json
from concurrent.futures import ThreadPoolExecutor, as_completed

from .utils import log_json


# ================================================================
#  可并行执行的步骤组 (组内步骤互不依赖)
#  默认: test + lint + cov 可并行
#  可通过环境变量 CJC_PARALLEL_GROUPS 自定义 JSON 格式覆盖
#  示例: CJC_PARALLEL_GROUPS='{"quality_checks":["Step5","Step6","Step7"]}'
# ================================================================

_DEFAULT_PARALLEL_GROUPS = {
    "quality_checks": ["Step5", "Step6", "Step7"],  # test + lint + cov 可并行
}


def _get_parallel_groups():
    """获取并行步骤组配置（支持环境变量覆盖）"""
    raw = os.environ.get("CJC_PARALLEL_GROUPS", "")
    if raw:
        try:
            custom = json.loads(raw)
            if isinstance(custom, dict) and all(
                isinstance(v, list) and all(isinstance(k, str) for k in v)
                for v in custom.values()
            ):
                return custom
        except (json.JSONDecodeError, TypeError):
            pass
    return _DEFAULT_PARALLEL_GROUPS


_PARALLEL_GROUPS = _get_parallel_groups()


# ================================================================
#  并行执行
# ================================================================

def execute_step_safe(step_key, ctx, execute_step_fn=None):
    """安全执行步骤 (供并行使用，返回结果而非 sys.exit)

    Args:
        step_key: 如 "Step5"
        ctx: 构建上下文
        execute_step_fn: 步骤执行函数 (driver._execute_step)，
                         通过依赖注入避免循环导入；
                         未传入时按需 lazy import driver._execute_step
                         (函数级导入，此时 driver.py 已完成模块加载)
    Returns:
        (ok: bool, msg: str)
    """
    if execute_step_fn is None:
        # 延迟导入: 运行时 driver.py 已加载完毕，不会触发模块级循环依赖
        from .driver import _execute_step as execute_step_fn
    try:
        execute_step_fn(step_key, ctx)
        return True, "完成"
    except SystemExit:
        return False, "退出"
    except Exception as e:
        log_json("parallel_warn", {"action": "execute_step", "step": step_key, "error": str(e)})
        return False, str(e)


def run_parallel_group(step_keys, ctx, execute_step_fn=None):
    """并行执行一组独立步骤

    Args:
        step_keys: ["Step5", "Step6", "Step7"]
        ctx: 构建上下文
        execute_step_fn: 步骤执行函数 (driver._execute_step)，
                         通过依赖注入避免循环导入；
                         未传入时由 execute_step_safe 内部 lazy import
                         (保留旧 2 参数调用兼容: run_parallel_group(keys, ctx))
    Returns:
        {step_key: {"ok": bool, "msg": str}}
    """
    if not step_keys:
        return {}

    print(f"\n  ⚡ 并行执行: {', '.join(step_keys)} (预计节省 30% 构建时间)")
    print(f"{'─' * 50}")

    results = {}
    with ThreadPoolExecutor(max_workers=len(step_keys)) as executor:
        futures = {
            executor.submit(execute_step_safe, k, ctx, execute_step_fn): k
            for k in step_keys
        }
        for future in as_completed(futures):
            key = futures[future]
            try:
                ok, msg = future.result()
                results[key] = {"ok": ok, "msg": msg}
                icon = "✅" if ok else "⚠ "
                print(f"  {icon} {key}: {msg}")
            except Exception as e:
                log_json("parallel_warn", {"action": "future_result", "step": key, "error": str(e)})
                results[key] = {"ok": False, "msg": str(e)}
                print(f"  ❌ {key}: {e}")

    print(f"{'─' * 50}")
    return results
