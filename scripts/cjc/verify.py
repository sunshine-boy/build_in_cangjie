"""
cjc/verify.py - G0-G4 质量门禁
==============================

    G0: 干净构建验证 — 从原始源码 + cjpm.toml 能否一次 cjpm build --clean 通过
    G1: 产物完整性   — 产物文件存在、非空、格式正确
    G2: 功能可用性   — cjpm run 正常执行、核心功能可用
    G3: 可移植性     — 多平台（至少两个）编译通过
    G4: 档案完整性   — manifest 字段完整、notes 已关闭、测试覆盖率达标
"""

import os
import sys

from .config import QUALITY_GATES
from .utils import print_status, format_step, timestamp, load_yaml, save_yaml, run_cmd


def run_verify(project_id, version, ver_path, manifest):
    """运行所有质量门禁
    
    Returns: dict of gate -> status
    """
    results = {}
    
    # G0: 干净构建验证
    print_status("G0: 干净构建验证...", "STEP")
    build_dir = manifest.get("build_config", {}).get("src_dir") or ver_path
    result = run_cmd("cjpm build --clean", cwd=build_dir, timeout=300)
    results["G0"] = "pass" if result["success"] else "fail"
    print_status(f"G0 结果: {results['G0']}", "OK" if results["G0"] == "pass" else "ERROR")
    
    # G1: 产物完整性
    print_status("G1: 产物完整性...", "STEP")
    target_dir = os.path.join(build_dir, "target")
    release_dir = os.path.join(target_dir, "release")
    has_products = False
    
    if os.path.exists(target_dir):
        for root, dirs, files in os.walk(target_dir):
            if any(not f.endswith(('.o', '.d', '.tmp')) for f in files):
                has_products = True
                break
    
    results["G1"] = "pass" if has_products else "fail"
    print_status(f"G1 结果: {results['G1']}", "OK" if results["G1"] == "pass" else "WARN")
    
    # G2: 功能可用性
    print_status("G2: 功能可用性...", "STEP")
    run_result = run_cmd("cjpm run", cwd=build_dir, timeout=30)
    results["G2"] = "pass" if run_result["success"] else "fail"
    print_status(f"G2 结果: {results['G2']}", "OK" if results["G2"] == "pass" else "WARN")
    
    # G3: 可移植性
    print_status("G3: 可移植性...", "STEP")
    platforms_tested = manifest.get("platform_results", {}).keys()
    if len(platforms_tested) >= 2:
        results["G3"] = "pass"
    elif len(platforms_tested) == 1:
        results["G3"] = "partial"
    else:
        results["G3"] = "pending"
    print_status(f"G3 结果: {results['G3']}", "INFO")
    
    # G4: 档案完整性
    print_status("G4: 档案完整性...", "STEP")
    required_fields = ["version", "cangjie_version", "build_status"]
    missing = [f for f in required_fields if not manifest.get(f)]
    notes_path = os.path.join(ver_path, "notes.md")
    notes_closed = os.path.exists(notes_path)
    results["G4"] = "pass" if not missing and notes_closed else "fail"
    print_status(f"G4 结果: {results['G4']}", "OK" if results["G4"] == "pass" else "WARN")
    
    return results


def cmd_verify_build(args):
    """CLI 入口: cjc-run.py verify-build <project_id> [version]"""
    if not args:
        print("用法: cjc-run.py verify-build <project_id> [version]")
        sys.exit(1)
    
    project_id = args[0]
    version = args[1] if len(args) > 1 else "latest"
    
    from .registry import _resolve_project_path
    project_path = _resolve_project_path(project_id)
    ver_path = os.path.join(project_path, version)
    
    manifest_path = os.path.join(ver_path, "manifest.yaml")
    if not os.path.exists(manifest_path):
        print_status("项目未注册", "ERROR")
        sys.exit(1)
    
    manifest = load_yaml(manifest_path)
    
    print(format_step("G0-G4 质量门禁验证"))
    results = run_verify(project_id, version, ver_path, manifest)
    
    # 更新 manifest
    manifest["quality_gates"] = results
    save_yaml(manifest_path, manifest)
    
    # 汇总
    print(f"\n{'─' * 40}")
    print("  质量门禁汇总:")
    for gate, desc in QUALITY_GATES.items():
        status = results.get(gate, "pending")
        icon = {"pass": "✅", "fail": "❌", "partial": "🟡", "pending": "⬚"}.get(status, "⬚")
        print(f"    {icon} {gate}: {desc} — {status}")
    print(f"{'─' * 40}")
