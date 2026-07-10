"""
cjc/platform.py - 多平台编译适配模块 (Phase 2)
=================================================

功能:
  - 自动检测当前平台 (macOS/Linux/Windows/HarmonyOS)
  - 平台特异性预扫描规则
  - 环境变量自动配置建议
  - 交叉编译参数生成
  - 平台兼容性报告

用法: cjc-run.py platform [detect|env|compat|all]
"""

import os
import sys
import platform as sys_platform

from .utils import print_status, format_step
from .cmd import run_cmd


# === 平台检测 ===
def detect_platform():
    """自动检测当前平台
    
    Returns:
        dict: {name, system, arch, is_harmonyos, is_wsl, cangjie_version}
    """
    system = sys_platform.system().lower()
    machine = sys_platform.machine().lower()
    
    # 平台名映射
    if system == "darwin":
        name = "macos"
        if machine == "arm64":
            arch = "aarch64"
        elif machine == "x86_64":
            arch = "x86_64"
    elif system == "linux":
        # 检测是否为 HarmonyOS
        is_ohos = os.path.exists("/system/lib64/libcangjie_runtime.z.so") or \
                  "ohos" in sys_platform.release().lower()
        name = "harmonyos" if is_ohos else "linux"
        arch = machine if machine in ("x86_64", "aarch64") else machine
    elif system == "windows":
        name = "windows"
        arch = "amd64" if machine in ("amd64", "x86_64") else machine
    else:
        name = system
        arch = machine
    
    # 检测仓颉版本
    cj_version = "unknown"
    result = run_cmd("cjc --version 2>/dev/null || cjpm --version 2>/dev/null")
    if result["success"]:
        v = result["stdout"]
        cj_version = v.split()[-1] if v.split() else "unknown"
    
    return {
        "name": name,
        "system": system,
        "arch": arch,
        "is_harmonyos": name == "harmonyos",
        "is_wsl": "microsoft" in sys_platform.release().lower() if system == "linux" else False,
        "cangjie_version": cj_version,
        "python_version": sys_platform.python_version(),
    }


# === 平台特异性配置 ===
PLATFORM_CONFIGS = {
    "macos": {
        "cc": "clang",
        "cxx": "clang++",
        "dylib_ext": ".dylib",
        "warnings": [
            "macOS: 首次使用需处理 stdx dylib quarantine",
            "sudo xattr -rd com.apple.quarantine /path/to/stdx/*.dylib",
        ],
        "env_vars": {
            "CC": "clang",
            "CXX": "clang++",
        },
    },
    "linux": {
        "cc": "clang",
        "cxx": "clang++",
        "dylib_ext": ".so",
        "warnings": [],
        "env_vars": {  # 仅用于 platform env 显示 export 命令，不供 run_cmd 消费
            "CC": "clang",
            "CXX": "clang++",
            "LD_LIBRARY_PATH": "${LD_LIBRARY_PATH}:/usr/local/lib",
        },
    },
    "windows": {
        "cc": "clang-cl",
        "cxx": "clang-cl",
        "dylib_ext": ".dll",
        "warnings": [
            "Windows: 确保仓颉工具链在 PATH 中",
            "Windows: 避免路径过长（> 260 字符）",
            "Windows: 使用 '/' 作为路径分隔符",
        ],
        "env_vars": {
            "CC": "clang-cl",
            "CXX": "clang-cl",
        },
    },
    "harmonyos": {
        "cc": "aarch64-linux-ohos-clang",
        "cxx": "aarch64-linux-ohos-clang++",
        "dylib_ext": ".so",
        "warnings": [
            "HarmonyOS: 部分 syscall 未实现 (setreuid/chroot)",
            "HarmonyOS: /tmp 可能只读，使用 $TMPDIR",
            "HarmonyOS: ELF 需要签名才能执行",
            "HarmonyOS: 仅 clang 可用 (无 gcc)",
        ],
        "env_vars": {
            "CC": "aarch64-linux-ohos-clang",
            "CXX": "aarch64-linux-ohos-clang++",
            "TMPDIR": "${HOME}",
            "DEFAULT_PREFIX": "${HOME}/usr/local",
        },
        "cross_compile": {
            "target": "aarch64-linux-ohos",
            "compile_option": '-B "${DEVECO_DIR}/plugins/cangjie/sdk/cangjie/compiler/third_party/llvm/bin" '
                           '-L "${DEVECO_DIR}/sdk/default/openharmony/native/sysroot/usr/lib/aarch64-linux-ohos"',
        },
    },
}


def get_platform_config():
    """获取当前平台的完整配置"""
    plat = detect_platform()
    config = PLATFORM_CONFIGS.get(plat["name"], PLATFORM_CONFIGS["linux"])
    plat["config"] = config
    return plat


def generate_cross_compile_config(target_platform):
    """生成交叉编译的 cjpm.toml 配置片段
    
    Args:
        target_platform: 目标平台名 (harmonyos/linux/windows/macos)
    
    Returns:
        str: cjpm.toml [target] 配置片段
    """
    configs = {
        "harmonyos": """
[target.aarch64-linux-ohos]
  compile-option = "-B \\"${DEVECO_DIR}/plugins/cangjie/sdk/cangjie/compiler/third_party/llvm/bin\\" -B \\"${DEVECO_DIR}/sdk/default/openharmony/native/sysroot/usr/lib/aarch64-linux-ohos\\" -L \\"${DEVECO_DIR}/sdk/default/openharmony/native/sysroot/usr/lib/aarch64-linux-ohos\\" --cfg \\"ohos=false\\""

[target.aarch64-linux-ohos.bin-dependencies]
    path-option = ["./libs/cangjie-stdx-ohos-aarch64-1.0.0.1/linux_ohos_aarch64_llvm/static/stdx"]
""",
        "linux": """
[target.x86_64-unknown-linux-gnu]
  compile-option = "--cfg \\"linux=true\\""
""",
    }
    return configs.get(target_platform, f"""
[target.{target_platform}]
  compile-option = ""
""")


def run_platform_scan(manifest=None):
    """运行平台特异性预扫描
    
    Returns:
        list[dict]: 平台相关的警告和建议
    """
    plat = get_platform_config()
    results = []
    
    # 基本平台信息
    results.append({
        "type": "info",
        "rule": "platform-detect",
        "message": f"检测到平台: {plat['name']} ({plat['arch']}) — 仓颉 {plat['cangjie_version']}",
    })
    
    # 平台特有警告
    for w in plat["config"].get("warnings", []):
        results.append({
            "type": "warning",
            "rule": f"platform-{plat['name']}",
            "message": w,
        })
    
    # macOS 特检: dylib quarantine
    if plat["name"] == "macos":
        # 检查是否有仓颉相关的 dylib
        result = run_cmd("find ~/.cangjie -name '*.dylib' 2>/dev/null | head -5")
        if result["stdout"]:
            results.append({
                "type": "info",
                "rule": "macos-dylib-detect",
                "message": f"发现仓颉 dylib 文件，如遇到加载问题请执行: sudo xattr -rd com.apple.quarantine ~/.cangjie",
            })
    
    # HarmonyOS 特检
    if plat["name"] == "harmonyos":
        # 检查 TMPDIR
        tmpdir = os.environ.get("TMPDIR", "")
        if not tmpdir or tmpdir == "/tmp":
            results.append({
                "type": "warning",
                "rule": "harmonyos-tmpdir",
                "message": "建议设置 export TMPDIR=${HOME} (HarmonyOS 上 /tmp 可能只读)",
            })
        
        # 检查 DevEco Studio
        deveco = os.environ.get("DEVECO_DIR", "")
        if not deveco:
            results.append({
                "type": "warning",
                "rule": "harmonyos-deveco",
                "message": "未检测到 DEVECO_DIR，交叉编译可能不可用",
            })
    
    # Windows 特检
    if plat["name"] == "windows":
        # 检查路径长度
        cwd = os.getcwd()
        if len(cwd) > 100:
            results.append({
                "type": "warning",
                "rule": "windows-path-length",
                "message": f"当前目录路径较长 ({len(cwd)} 字符)，可能触发 Windows 路径限制",
            })
    
    return results, plat


def cmd_platform(args: list) -> None:
    """CLI 入口: cjc-run.py platform [detect|env|compat|all]"""
    subcmd = args[0] if args else "all"
    
    if subcmd in ("detect", "all"):
        plat = detect_platform()
        print(format_step("平台检测"))
        print(f"  系统:      {plat['system']}")
        print(f"  平台名:    {plat['name']}")
        print(f"  架构:      {plat['arch']}")
        print(f"  仓颉版本:  {plat['cangjie_version']}")
        print(f"  HarmonyOS: {plat['is_harmonyos']}")
        print(f"  WSL:       {plat['is_wsl']}")
    
    if subcmd in ("env", "all"):
        plat = detect_platform()
        config = PLATFORM_CONFIGS.get(plat["name"], {})
        
        print(format_step("推荐环境变量"))
        env_vars = config.get("env_vars", {})
        for k, v in env_vars.items():
            print(f"  export {k}={v}")
        
        if plat["name"] == "harmonyos":
            print(f"\n  交叉编译配置:")
            print(generate_cross_compile_config("harmonyos"))
    
    if subcmd in ("compat", "all"):
        print(format_step("平台兼容性扫描"))
        results, plat = run_platform_scan()
        
        for r in results:
            icon = {"info": "  ℹ", "warning": "  ⚠", "error": "  ❌"}.get(r["type"], "  ·")
            print(f"  {icon} [{r['rule']}] {r['message']}")
    
    if subcmd == "all":
        print(f"\n  提示: cjc-run.py engine 会自动使用平台信息优化匹配")
