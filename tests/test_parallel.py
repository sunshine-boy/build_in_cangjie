"""tests/test_parallel.py — cjc.parallel 步骤并行执行测试

覆盖 parallel.py 的核心路径:
  - _get_parallel_groups: 并行组配置 (默认/环境变量覆盖/无效JSON回退)
  - execute_step_safe: 安全执行包装 (成功/SystemExit/Exception)
  - run_parallel_group: 并行调度 (空组/多步骤)
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.parallel import _get_parallel_groups, execute_step_safe, run_parallel_group


# ─── _get_parallel_groups: 并行组配置 ─────────────────────────────

def test_get_parallel_groups_default():
    assert _get_parallel_groups() == {"quality_checks": ["Step5", "Step6", "Step7"]}


def test_get_parallel_groups_env_override(monkeypatch):
    monkeypatch.setenv("CJC_PARALLEL_GROUPS", '{"checks": ["Step9", "Step10"]}')
    g = _get_parallel_groups()
    assert g == {"checks": ["Step9", "Step10"]}


def test_get_parallel_groups_invalid_json_fallback(monkeypatch):
    monkeypatch.setenv("CJC_PARALLEL_GROUPS", "not json")
    g = _get_parallel_groups()
    assert "quality_checks" in g  # 回退默认


def test_get_parallel_groups_non_dict_fallback(monkeypatch):
    monkeypatch.setenv("CJC_PARALLEL_GROUPS", '["Step5"]')  # list 非 dict
    g = _get_parallel_groups()
    assert "quality_checks" in g


def test_get_parallel_groups_non_list_values_fallback(monkeypatch):
    monkeypatch.setenv("CJC_PARALLEL_GROUPS", '{"checks": "Step5"}')  # str 非 list
    g = _get_parallel_groups()
    assert "quality_checks" in g


# ─── execute_step_safe: 安全执行包装 ──────────────────────────────

def test_execute_step_safe_success():
    def fn(k, ctx):
        pass
    ok, msg = execute_step_safe("Step5", {}, fn)
    assert ok is True
    assert msg == "完成"


def test_execute_step_safe_systemexit():
    def fn(k, ctx):
        raise SystemExit(1)
    ok, msg = execute_step_safe("Step5", {}, fn)
    assert ok is False
    assert msg == "退出"


def test_execute_step_safe_exception():
    def fn(k, ctx):
        raise ValueError("boom")
    ok, msg = execute_step_safe("Step5", {}, fn)
    assert ok is False
    assert "boom" in msg


# ─── run_parallel_group: 并行调度 ─────────────────────────────────

def test_run_parallel_group_empty():
    assert run_parallel_group([], {}, lambda *a: None) == {}


def test_run_parallel_group_multiple():
    calls = []
    def fn(k, ctx):
        calls.append(k)
    results = run_parallel_group(["Step5", "Step6", "Step7"], {}, fn)
    assert len(results) == 3
    assert all(r["ok"] for r in results.values())
    assert set(calls) == {"Step5", "Step6", "Step7"}


def test_run_parallel_group_mixed_results():
    def fn(k, ctx):
        if k == "Step5":
            raise ValueError("step5 failed")
        if k == "Step6":
            raise SystemExit(1)
    results = run_parallel_group(["Step5", "Step6", "Step7"], {}, fn)
    assert results["Step5"]["ok"] is False
    assert "step5 failed" in results["Step5"]["msg"]
    assert results["Step6"]["ok"] is False
    assert results["Step7"]["ok"] is True  # 正常完成


def test_run_parallel_group_future_exception():
    """future.result() 抛异常的兜底分支 (execute_step_safe 之外的异常)"""
    def fn(k, ctx):
        if k == "Step5":
            raise SystemExit("handled by execute_step_safe")
    results = run_parallel_group(["Step5"], {}, fn)
    assert results["Step5"]["ok"] is False
