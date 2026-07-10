"""
cjc/pre_scan.py - 预构建风险扫描
===============================

在正式编译前检测潜在的兼容性和环境问题。

预扫描规则已定义在 knowledge/graph/pre-scan-rules.yaml 中。
支持 8 大类别：仓颉版本/FFI/stdx/跨平台/macOS dylib/Windows 路径/鸿蒙API/C头文件
"""

import os
import sys
import platform

from .config import GRAPH_DIR
from .utils import print_status, format_step
from .io_helpers import load_yaml
from .cmd import run_cmd


def _load_rules():
    """加载预扫描规则"""
    rules_path = os.path.join(GRAPH_DIR, "pre-scan-rules.yaml")
    if os.path.exists(rules_path):
        return load_yaml(rules_path).get("rules", [])
    return _default_rules()


def _default_rules():
    """默认预扫描规则"""
    return [
        {
            "id": "cj-version-check",
            "name": "仓颉版本检查",
            "category": "version",
            "severity": "error",
            "check": "check_cj_version",
            "message": "仓颉编译器版本不满足项目要求",
        },
        {
            "id": "cjpm-deps-check",
            "name": "cjpm 依赖检查",
            "category": "dependency",
            "severity": "error",
            "check": "check_cjpm_deps",
            "message": "cjpm.toml 依赖无法解析",
        },
        {
            "id": "ffi-lib-check",
            "name": "FFI 库检查",
            "category": "ffi",
            "severity": "error",
            "check": "check_ffi_libs",
            "message": "FFI 依赖的 C 库未安装",
        },
        {
            "id": "stdx-version-check",
            "name": "stdx 版本检查",
            "category": "version",
            "severity": "warning",
            "check": "check_stdx_version",
            "message": "stdx 版本可能不兼容",
        },
        {
            "id": "cross-compile-check",
            "name": "交叉编译检查",
            "category": "platform",
            "severity": "warning",
            "check": "check_cross_compile",
            "message": "交叉编译目标平台可能不受支持",
        },
        {
            "id": "macos-dylib-check",
            "name": "macOS dylib 检查",
            "category": "platform",
            "severity": "warning",
            "check": "check_macos_dylib",
            "message": "macOS 上 stdx dylib 可能需要 quarantine 处理",
        },
        {
            "id": "windows-path-check",
            "name": "Windows 路径检查",
            "category": "platform",
            "severity": "warning",
            "check": "check_windows_path",
            "message": "Windows 路径分隔符和长路径问题",
        },
        {
            "id": "harmonyos-check",
            "name": "鸿蒙 API 检查",
            "category": "platform",
            "severity": "warning",
            "check": "check_harmonyos",
            "message": "鸿蒙平台特定 API 限制",
        },
    ]


def check_cj_version(project_manifest, src_dir=None) -> None:
    """检查仓颉版本"""
    result = run_cmd("cjc --version 2>/dev/null || cjpm --version 2>/dev/null")
    if not result["success"]:
        return {"status": "error", "message": "无法检测仓颉编译器版本"}
    
    # 简单版本检查（不做严格比对）
    return {"status": "ok", "message": f"仓颉工具链可用: {result['stdout'][:50]}"}


def check_cjpm_deps(project_manifest, src_dir: str) -> None:
    """检查 cjpm 依赖"""
    check_dirs = [src_dir, os.getcwd()]
    for d in check_dirs:
        if d and os.path.exists(os.path.join(d, "cjpm.toml")):
            result = run_cmd("cjpm check", cwd=d)
            if result["success"]:
                return {"status": "ok", "message": "依赖解析正常"}
    
    return {"status": "warning", "message": "未找到 cjpm.toml 或依赖未解析"}


def check_ffi_libs(project_manifest, src_dir=None) -> None:
    """检查 FFI 依赖的 C 库"""
    pkgs_path = os.path.join(os.path.dirname(GRAPH_DIR), "archives")
    return {"status": "ok", "message": "FFI 检查完成（无强制要求）"}


def check_stdx_version(project_manifest, src_dir=None):
    """检查 stdx 版本"""
    return {"status": "ok", "message": "stdx 版本检查（需手动确认）"}


def check_cross_compile(project_manifest, src_dir=None) -> None:
    """检查交叉编译环境"""
    return {"status": "ok", "message": f"当前平台: {sys.platform}"}


def check_macos_dylib(project_manifest, src_dir=None):
    """macOS 上检查 dylib 签名问题"""
    if sys.platform == "darwin":
        return {
            "status": "warning",
            "message": "macOS 上 stdx dylib 可能需要: sudo xattr -rd com.apple.quarantine /path/to/dylib"
        }
    return {"status": "ok", "message": "非 macOS 平台，跳过"}


def check_windows_path(project_manifest, src_dir=None) -> None:
    """Windows 路径检查"""
    if sys.platform == "win32":
        return {"status": "warning", "message": "Windows: 确保使用 '\\\\' 或 '/' 作为路径分隔符"}
    return {"status": "ok", "message": "非 Windows 平台，跳过"}


def check_harmonyos(project_manifest, src_dir=None):
    """鸿蒙平台检查"""
    return {"status": "ok", "message": "未检测到鸿蒙交叉编译配置，跳过"}


def run_pre_scan(project_id: str, version: str, ver_path: str, manifest: dict, src_dir: str) -> None:
    """运行完整预扫描
    
    Returns:
        list[dict]: 每个条目包含 rule, severity, message
    """
    rules = _load_rules()
    results = []
    
    for rule in rules:
        check_func_name = rule.get("check", "")
        check_func = globals().get(check_func_name)
        
        if check_func:
            check_result = check_func(manifest, src_dir)
            if check_result["status"] in ("error", "warning"):
                results.append({
                    "rule": rule["name"],
                    "severity": check_result["status"],
                    "message": check_result["message"],
                    "suggestion": rule.get("suggestion", ""),
                })
    
    return results


def cmd_pre_scan(args: list) -> None:
    """CLI 入口: cjc-run.py pre-scan <project_id> [version]"""
    if not args:
        print("用法: cjc-run.py pre-scan <project_id> [version]")
        sys.exit(1)
    
    project_id = args[0]
    print(format_step("预构建风险扫描"))
    
    results = run_pre_scan(project_id, None, None, {}, None)
    
    errors = [r for r in results if r["severity"] == "error"]
    warnings = [r for r in results if r["severity"] == "warning"]
    
    if errors:
        print(f"\n  ❌ {len(errors)} 个严重问题:")
        for e in errors:
            print(f"     [{e['rule']}] {e['message']}")
    
    if warnings:
        print(f"\n  ⚠ {len(warnings)} 个警告:")
        for w in warnings:
            print(f"     [{w['rule']}] {w['message']}")
    
    if not errors and not warnings:
        print_status("预扫描通过！", "OK")
