"""
cjc/package_builder.py - 增强打包模块
===============================
打包 → Strip → SHA256 → RPATH fix → 归档

增强项 (v2):
  - SHA256 哈希签名: 每个 .tar.gz 自动生成 .sha256
  - Strip 瘦身: macOS/Linux 自动 strip 二进制 (减小 30-50% 体积)
  - RPATH fix: macOS dylib 自动修改 install_name
  - 多平台命名: {name}-{version}-{platform}-{arch}.tar.gz
"""

import os
import sys
import re
import hashlib
import shutil
import subprocess
import tarfile

from .config import ARCHIVES_DIR
from .utils import print_status, format_step, run_cmd, save_yaml, load_yaml, save_text, timestamp, log_json


def _detect_platform_arch():
    """检测当前平台和架构"""
    plat = sys.platform
    if plat == "darwin":
        os_name = "macos"
    elif plat == "win32":
        os_name = "windows"
    elif os.path.exists("/system/lib64/libcangjie_runtime.z.so"):
        os_name = "harmonyos"
    else:
        os_name = "linux"
    
    import platform
    machine = platform.machine()
    arch_map = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}
    arch = arch_map.get(machine, machine)
    
    return os_name, arch


def _strip_binary(filepath):
    """Strip 瘦身二进制文件"""
    try:
        if sys.platform == "darwin":
            subprocess.run(["strip", "-x", filepath], capture_output=True, timeout=30)
        elif sys.platform == "linux":
            subprocess.run(["strip", "--strip-unneeded", filepath], capture_output=True, timeout=30)
        return True
    except Exception:
        return False


def _fix_rpath_macos(filepath):
    """修复 macOS dylib install_name"""
    if sys.platform != "darwin":
        return
    if not (filepath.endswith('.dylib') or filepath.endswith('.so')):
        return
    try:
        basename = os.path.basename(filepath)
        subprocess.run(
            ["install_name_tool", "-id", f"@rpath/{basename}", filepath],
            capture_output=True, timeout=10
        )
    except Exception as e:
        log_json("error", {"phase": "package", "action": "install_name_tool", "filepath": filepath, "error": str(e)})
        # install_name_tool 失败不影响打包, 但 rpath 可能不正确, 记录告警


def _compute_sha256(filepath):
    """计算文件 SHA256"""
    sha = hashlib.sha256()
    with open(filepath, 'rb') as f:
        while chunk := f.read(8192):
            sha.update(chunk)
    return sha.hexdigest()


def _generate_package_name(project_id, version, platform, arch):
    """生成规范化包名: {name}-{version}-{platform}-{arch}.tar.gz"""
    name = project_id.replace('/', '_')
    return f"{name}-{version}-{platform}-{arch}.tar.gz"


def _collect_artifacts(src_dir):
    """收集构建产物 (target/release 目录)"""
    target_dir = os.path.join(src_dir, "target")
    release_dir = os.path.join(target_dir, "release")
    artifacts = []
    
    if os.path.isdir(release_dir):
        for root, dirs, files in os.walk(release_dir):
            for f in files:
                fpath = os.path.join(root, f)
                rel = os.path.relpath(fpath, release_dir)
                artifacts.append((fpath, rel, os.path.getsize(fpath)))
        return artifacts, release_dir
    
    if os.path.isdir(target_dir):
        for root, dirs, files in os.walk(target_dir):
            for f in files:
                if f.endswith(('.o', '.d', '.a', '.tmp', '.cjo')):
                    continue
                fpath = os.path.join(root, f)
                rel = os.path.relpath(fpath, target_dir)
                artifacts.append((fpath, rel, os.path.getsize(fpath)))
        return artifacts, target_dir
    
    return [], None


def build_package(project_id, version, ver_path, manifest, src_dir):
    """构建增强打包产物
    
    Returns: dict with package info, or None if failed
    """
    print_status("打包构建产物 (Enhanced v2)...", "STEP")
    
    build_dir = src_dir or ver_path
    packaging_dir = os.path.join(ver_path, "packaging")
    os.makedirs(packaging_dir, exist_ok=True)
    
    # 检测平台
    os_name, arch = _detect_platform_arch()
    pkg_name = _generate_package_name(project_id, version, os_name, arch)
    
    print_status(f"目标平台: {os_name}-{arch}", "INFO")
    print_status(f"包名: {pkg_name}", "INFO")
    
    # 收集产物
    artifacts, base_dir = _collect_artifacts(build_dir)
    
    if not artifacts:
        print_status("未找到可打包的构建产物", "WARN")
        print_status("（项目可能使用 cjpm 管理，跳过打包）", "INFO")
        return {"name": pkg_name, "status": "skipped", "artifacts": 0}
    
    # 输出产物清单
    total_size = sum(s for _, _, s in artifacts)
    print(f"\n  产物清单 ({len(artifacts)} 个文件, {_format_size(total_size)}):")
    for fpath, rel, size in artifacts:
        print(f"    {rel} ({_format_size(size)})")
    
    # === Strip 瘦身 ===
    stripped = 0
    saved_size = 0
    for fpath, rel, size in artifacts:
        if any(fpath.endswith(ext) for ext in ('.so', '.dylib', '.dll', '')):
            # 可执行文件或共享库
            ext = os.path.splitext(fpath)[1]
            if ext in ('', '.so', '.dylib') and os.access(fpath, os.X_OK):
                before = os.path.getsize(fpath)
                if _strip_binary(fpath):
                    after = os.path.getsize(fpath)
                    saved = before - after
                    if saved > 0:
                        stripped += 1
                        saved_size += saved
    
    if stripped > 0:
        print_status(f"Strip: {stripped} 个文件瘦身, 节省 {_format_size(saved_size)}", "OK")
    # ===================
    
    # === RPATH fix (macOS) ===
    if os_name == "macos":
        for fpath, rel, size in artifacts:
            _fix_rpath_macos(fpath)
    # =========================
    
    # === 创建 tar.gz ===
    output_path = os.path.join(packaging_dir, pkg_name)
    print(f"\n  打包: {output_path} ...")
    
    if base_dir:
        with tarfile.open(output_path, "w:gz") as tar:
            for fpath, rel, size in artifacts:
                arcname = os.path.relpath(fpath, base_dir)
                tar.add(fpath, arcname=arcname)
    else:
        with tarfile.open(output_path, "w:gz") as tar:
            for fpath, rel, size in artifacts:
                tar.add(fpath, arcname=rel)
    # ======================
    
    # === SHA256 签名 ===
    sha256 = _compute_sha256(output_path)
    sha_file = output_path + ".sha256"
    save_text(sha_file, f"{sha256}  {pkg_name}\n")
    print_status(f"SHA256: {sha256[:16]}... ({sha_file})", "OK")
    # =====================
    
    pkg_size = os.path.getsize(output_path)
    print_status(f"打包完成: {pkg_name} ({_format_size(pkg_size)})", "OK")
    
    # 更新 manifest
    pkg_info = {
        "name": pkg_name,
        "path": output_path,
        "size": pkg_size,
        "sha256": sha256,
        "platform": os_name,
        "arch": arch,
        "artifacts": len(artifacts),
        "stripped_files": stripped,
        "saved_bytes": saved_size,
    }
    
    manifest["build_config"]["package"] = pkg_info
    manifest_path = os.path.join(ver_path, "manifest.yaml")
    save_yaml(manifest_path, manifest)
    
    return pkg_info


def _format_size(size):
    """格式化文件大小"""
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def cmd_package(args):
    """CLI 入口: cjc-run.py package <project_id> [version]"""
    if not args:
        print("用法: cjc-run.py package <project_id> [version]")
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
    src_dir = manifest.get("build_config", {}).get("src_dir")
    
    print(format_step("打包归档 (Enhanced v2)"))
    result = build_package(project_id, version, ver_path, manifest, src_dir)
    if result and result.get("status") != "skipped":
        print(f"\n  ✅ 分发就绪: cp {result.get('path', '')} cj-pkgs/packages/")
