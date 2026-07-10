"""
cjc/dispatch_executor.py — 批量调度执行器 (自 dispatch_v2.py 拆分)
=====================================================================
G1 拆分: 从 ~750 行的 dispatch_v2.py 中独立出执行相关函数。

功能:
  - _build_single()      单个项目的构建执行器 (子线程)
  - _verify_single()     单个项目 G0-G5 质量门禁验证
  - _verify_and_retry()  构建 + 质量门禁 + 自动打回重做循环

命名消歧 (P5 问题3): 本模块 _build_single 内构造的 ctx (含 project_id /
version / ver_path / manifest ...) 是「构建上下文」, 与 dispatch_v2.py 的
ctx (含 projects / parallel / do_verify ...) 是「调度上下文」同名但异构。
两者无任何字段交集, 互不可通用。下文统一称 build_ctx / dispatch_ctx 以别。
"""

import os
import time
import json

from .config import ARCHIVES_DIR, BUILD_STEPS
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import load_yaml


def _build_single(project_id: str, version: str, results_dict) -> None:
    """单个项目的构建执行器 (在子线程中运行, 使用新 ctx API)"""
    from .registry import _resolve_project_path

    project_path = _resolve_project_path(project_id)
    ver_path = os.path.join(project_path, version)
    manifest_path = os.path.join(ver_path, "manifest.yaml")

    if not os.path.exists(manifest_path):
        results_dict[project_id] = {"status": "error", "error": "未注册"}
        return

    manifest = load_yaml(manifest_path)
    src_dir = manifest.get("build_config", {}).get("src_dir")

    results_dict[project_id] = {"status": "building", "started": timestamp(), "steps_completed": 0}

    # 构造 build_ctx 构建上下文 (对接 driver.py @step 注册表)
    # 注意: 这是「构建上下文」, 与 dispatch_v2.py 的「调度上下文」ctx 同名异构, 见模块头注释
    build_ctx = {
        "project_id": project_id,
        "version": version,
        "ver_path": ver_path,
        "src_dir": src_dir or ver_path,
        "manifest": manifest,
        "manifest_path": manifest_path,
        "repo_url": manifest.get("repo_url", ""),
        "step_durations": {},
        "start_time": time.time(),
    }

    try:
        steps = list(BUILD_STEPS.keys())
        for step_key in steps:
            step_name = BUILD_STEPS[step_key]

            try:
                from .driver import _execute_step
                _execute_step(step_key, build_ctx)
                results_dict[project_id]["steps_completed"] = len(
                    [k for k in steps[:steps.index(step_key) + 1]]
                )
            except SystemExit as e:
                results_dict[project_id]["status"] = "failed"
                results_dict[project_id]["failed_at"] = f"{step_key}: {step_name}"
                results_dict[project_id]["resume_cmd"] = (
                    f"cjc-run.py build {project_id} {version} --resume-from={step_key}"
                )
                results_dict[project_id]["last_error"] = str(e)
                return

        results_dict[project_id]["status"] = "success"
        results_dict[project_id]["completed"] = timestamp()

    except Exception as e:
        # _execute_step 内部已捕获已知异常并 sys.exit, 到此的是真未知异常, 保留 broad 但加日志
        log_json("error", {"phase": "dispatch_build", "project": project_id, "error": str(e)})
        results_dict[project_id]["status"] = "failed"
        results_dict[project_id]["error"] = str(e)
        results_dict[project_id]["resume_cmd"] = f"cjc-run.py build {project_id} {version}"


def _verify_single(project_id: str, version: str) -> None:
    """对单个项目运行 G0-G5 质量门禁验证

    Returns:
        dict: {"passed": bool, "gates": {G0: pass/fail, ...}, "failed_gates": [...]}
    """
    from .registry import _resolve_project_path
    from .verify import run_verify

    project_path = _resolve_project_path(project_id)
    ver_path = os.path.join(project_path, version)
    manifest_path = os.path.join(ver_path, "manifest.yaml")

    if not os.path.exists(manifest_path):
        return {"passed": False, "error": "manifest missing"}

    manifest = load_yaml(manifest_path)
    results = run_verify(project_id, version, ver_path, manifest)

    failed_gates = [g for g, s in results.items() if s != "pass"]
    passed = len(failed_gates) == 0

    return {
        "passed": passed,
        "gates": results,
        "failed_gates": failed_gates,
        "pass_count": len(results) - len(failed_gates),
        "total_gates": len(results),
    }


def _verify_and_retry(project_id: str, version: str, max_retries=3, results_dict=None) -> None:
    """质量门禁检查 + 自动打回重做循环

    流程:
      1. 构建完成后运行 G0-G5 验证
      2. 如果全部 pass → 完成
      3. 如果有 fail → 记录失败门禁 → 重试 (最多 max_retries 次)
      4. 重试策略: 从第一个失败的步骤恢复
      5. 超过 max_retries → 标记为 rejected

    Args:
        project_id: 项目标识
        version: 版本号
        max_retries: 最大重试次数 (默认 3)
        results_dict: 共享状态字典 (用于进度报告)

    Returns:
        dict: 最终状态
    """
    status = {
        "project_id": project_id,
        "version": version,
        "status": "pending",
        "retries": 0,
        "max_retries": max_retries,
        "verify_history": [],
    }

    # 首次构建
    _build_single(project_id, version, status)

    if status.get("status") == "failed":
        # 构建本身失败了 (非质量门禁)
        if results_dict is not None:
            results_dict[project_id] = status
        return status

    # 质量门禁循环
    for attempt in range(1, max_retries + 2):  # +1 首次检查, +1 最后机会
        verify_result = _verify_single(project_id, version)
        status["verify_history"].append({
            "attempt": attempt,
            "passed": verify_result["passed"],
            "failed_gates": verify_result["failed_gates"],
        })

        if verify_result["passed"]:
            status["status"] = "verified"
            status["retries"] = attempt - 1
            if results_dict is not None:
                results_dict[project_id] = status
            return status

        # 质量不达标 — 打回重做
        failed = verify_result["failed_gates"]

        if attempt <= max_retries:
            print_status(
                f"  🔄 打回重做 /{max_retries}: "
                f"{project_id} — 失败门禁 [{', '.join(failed)}]",
                "WARN"
            )
            # 从断点恢复 (重试完整管线, 让缓存跳过已完成步骤)
            # P5 问题4: 传同一 status dict 而非空 {}, 首次的 steps_completed/started
            #           否则被空 dict 覆盖丢失, 最终 results_dict 只反映最后一次
            retry_status = {"steps_completed": 0}
            _build_single(project_id, version, retry_status)
            status["retries"] = attempt
            status["steps_completed"] = retry_status.get("steps_completed", 0)
        else:
            # 超过最大重试次数
            status["status"] = "rejected"
            status["retries"] = attempt - 1
            status["last_failed_gates"] = failed
            print_status(
                f"  ❌ 超过重试上限: {project_id} — "
                f"仍未通过门禁 [{', '.join(failed)}], "
                f"共 {attempt - 1} 次",
                "ERROR"
            )
            if results_dict is not None:
                results_dict[project_id] = status
            return status

    return status
