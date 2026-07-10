"""cjc/verify_core.py — G0-G6 质量门禁验证逻辑 (精简版)

拆解后职责:
  - run_verify: orchestrator, 编排 G0-G4 + 委派 G5/G6
  - _should_rework / _get_failed_gates: 判定辅助
  - re-export from verify_g5.py, verify_g6.py

拆出:
  - verify_g5.py: _scan_src_modules / _run_g5_check / _print_g5_detail / _inject_rework_notes
  - verify_g6.py: _scan_cangjie_public_api / _gather_upstream_api /
                   _compute_api_coverage / _generate_g6_reports / _run_g6_check
"""

import os
from typing import Optional, Dict, Any, List, Tuple

from .config import QUALITY_GATES, ARCHIVES_DIR, PROJECT_ROOT
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import load_yaml, save_yaml, save_text, load_text
from .cmd import run_cmd
from .cache import compute_src_hash

# ─── 从 G5 模块导入 ─────────────────────────────────────────
from .verify_g5 import (
    _scan_src_modules,
    _run_g5_check,
    _print_g5_detail,
    _inject_rework_notes,
)

# ─── 从 G6 模块导入 ─────────────────────────────────────────
from .verify_g6 import (
    _scan_cangjie_public_api,
    _gather_upstream_api,
    _compute_api_coverage,
    _generate_g6_reports,
    _run_g6_check,
)


def run_verify(project_id: str, version: str, ver_path: str, manifest: dict, check_g5=True) -> None:
    """运行所有质量门禁

    Args:
        check_g5: 是否执行 G5 检查（dispatch collect 场景可跳过）

    Returns: dict of gate -> status/detail
    """
    results = {}

    # G0: 干净构建验证 — 增量安全版 (P3-5)
    print_status("G0: 干净构建验证...", "STEP")
    build_dir = manifest.get("build_config", {}).get("src_dir") or ver_path
    target_dir = os.path.join(build_dir, "target")
    last_hash = manifest.get("build_config", {}).get("last_build_hash", "")
    src_hash = compute_src_hash(build_dir) if build_dir else None
    artifacts_exist = (
        os.path.exists(os.path.join(target_dir, "release"))
        and any(
            f for f in os.listdir(os.path.join(target_dir, "release"))
            if not f.endswith((".o", ".d", ".tmp"))
        )
    ) if os.path.isdir(os.path.join(target_dir, "release")) else False

    if src_hash and last_hash == src_hash and artifacts_exist:
        print_status("G0: src_hash 未变化 + 产物存在，跳过构建", "OK")
        results["G0"] = {"status": "pass", "detail": {"cached": True, "src_hash": src_hash}}
    else:
        reason = []
        if not src_hash:
            reason.append("无法计算 src_hash")
        elif last_hash != src_hash:
            reason.append(f"源码变更 ({last_hash[:12] if last_hash else '无'} → {src_hash[:12]})")
        if not artifacts_exist:
            reason.append("产物缺失")
        print_status(f"G0:{'; '.join(reason)}，执行干净构建...", "INFO")
        clean_result = run_cmd("cjpm clean", cwd=build_dir, timeout=60)
        result = run_cmd("cjpm build", cwd=build_dir, timeout=300)
        passed = result["success"]
        results["G0"] = {"status": "pass" if passed else "fail"}
        if passed and src_hash:
            manifest.setdefault("build_config", {})["last_build_hash"] = src_hash
            save_yaml(os.path.join(ver_path, "manifest.yaml"), manifest)
        print_status(f"G0 结果: {results['G0']['status']}",
                     "OK" if results["G0"]["status"] == "pass" else "ERROR")

    # G1: 产物完整性
    print_status("G1: 产物完整性...", "STEP")
    release_dir = os.path.join(build_dir, "build", "release")
    has_products = False
    scan_dirs = [release_dir]
    src_parent = os.path.dirname(build_dir)
    if os.path.isdir(src_parent) and src_parent != build_dir:
        for sub in os.listdir(src_parent):
            sub_release = os.path.join(src_parent, sub, "build", "release")
            if os.path.isdir(sub_release) and sub_release not in scan_dirs:
                scan_dirs.append(sub_release)
    for rd in scan_dirs:
        if not os.path.exists(rd):
            continue
        for root, dirs, files in os.walk(rd):
            if any(not f.endswith(('.o', '.d', '.tmp', '.o.d', '-cache.json', '.build-logs'))
                   and not f.endswith('.log')
                   for f in files):
                has_products = True
                break
        if has_products:
            break
    g1_detail = {"has_release_dir": os.path.exists(release_dir), "has_products": has_products,
                 "scanned_dirs": len(scan_dirs)}
    results["G1"] = {"status": "pass" if has_products else "fail", "detail": g1_detail}
    print_status(f"G1 结果: {results['G1']['status']}",
                 "OK" if results["G1"]["status"] == "pass" else "WARN")

    # G2: 功能可用性
    print_status("G2: 功能可用性...", "STEP")
    run_result = run_cmd("cjpm run", cwd=build_dir, timeout=30)
    results["G2"] = {"status": "pass" if run_result["success"] else "fail"}
    print_status(f"G2 结果: {results['G2']['status']}",
                 "OK" if results["G2"]["status"] == "pass" else "WARN")

    # G3: 可移植性
    print_status("G3: 可移植性...", "STEP")
    platforms_tested = list(manifest.get("platform_results", {}).keys())
    if len(platforms_tested) >= 2:
        g3_status = "pass"
    elif len(platforms_tested) == 1:
        g3_status = "partial"
    else:
        g3_status = "pending"
    results["G3"] = {"status": g3_status, "detail": {"platforms": platforms_tested}}
    print_status(f"G3 结果: {results['G3']['status']} ({', '.join(platforms_tested) or '无'})", "INFO")

    # G4: 档案完整性
    print_status("G4: 档案完整性...", "STEP")
    required_fields = ["version", "cangjie_version", "build_status"]
    missing_fields = [f for f in required_fields if not manifest.get(f)]
    notes_path = os.path.join(ver_path, "notes.md")
    notes_closed = os.path.exists(notes_path)
    g4_issues = []
    if missing_fields:
        g4_issues.append(f"缺少字段: {', '.join(missing_fields)}")
    if not notes_closed:
        g4_issues.append("notes.md 不存在")
    results["G4"] = {
        "status": "pass" if not missing_fields and notes_closed else "fail",
        "detail": {"missing_fields": missing_fields, "notes_exists": notes_closed,
                   "issues": g4_issues},
    }
    print_status(f"G4 结果: {results['G4']['status']}",
                 "OK" if results["G4"]["status"] == "pass" else "WARN")

    # G5: 功能完备性
    if check_g5:
        print_status("G5: 功能完备性检查...", "STEP")
        g5_result = _run_g5_check(project_id, ver_path, manifest)
        results["G5"] = g5_result
        status = g5_result["status"]
        print_status(f"G5 结果: {status}",
                     "OK" if status == "pass" else "WARN" if status == "partial" else "ERROR")
        _print_g5_detail(g5_result["detail"])
    else:
        results["G5"] = {"status": "skipped", "detail": {}}
        print_status("G5: 已跳过 (由上层调度)", "INFO")

    # G6: API 覆盖与测试映射
    print_status("G6: API 覆盖与测试映射检查...", "STEP")
    g6_result = _run_g6_check(ver_path, manifest)
    results["G6"] = g6_result
    print_status(f"G6 结果: {g6_result['status']}",
                 "OK" if g6_result['status'] == 'pass' else "WARN" if g6_result['status'] == 'warn' else "ERROR")

    return results


def _should_rework(results: dict) -> None:
    """判断是否需要打回"""
    for gate_key, gate_val in results.items():
        if isinstance(gate_val, dict):
            status = gate_val.get("status", "pending")
        else:
            status = gate_val
        if status == "fail":
            return True
    return False


def _get_failed_gates(results: dict) -> None:
    """获取所有失败的/partial的门禁列表"""
    failed = []
    for gate_key, gate_val in results.items():
        if isinstance(gate_val, dict):
            status = gate_val.get("status", "pending")
        else:
            status = gate_val
        if status in ("fail", "partial"):
            failed.append((gate_key, status))
    return failed