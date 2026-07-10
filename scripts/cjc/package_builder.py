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
import json
import hashlib
import shutil
import subprocess
import tarfile

from .config import ARCHIVES_DIR
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import save_yaml, load_yaml, save_text
from .cmd import run_cmd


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


def _strip_binary(filepath: str) -> None:
    """Strip 瘦身二进制文件"""
    try:
        if sys.platform == "darwin":
            subprocess.run(["strip", "-x", filepath], capture_output=True, timeout=30)
        elif sys.platform == "linux":
            subprocess.run(["strip", "--strip-unneeded", filepath], capture_output=True, timeout=30)
        return True
    except (subprocess.SubprocessError, FileNotFoundError, OSError) as e:
        log_json("package_warn", {"action": "strip_binary", "filepath": filepath, "error": str(e)})
        return False


def _fix_rpath_macos(filepath: str) -> None:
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
# N1 下沉: _compute_sha256 统一到 security.py, _format_size 统一到 io_helpers.py
from .security import _compute_sha256
from .io_helpers import _format_size


def _generate_package_name(project_id: str, version: str, platform: str, arch) -> None:
    """生成规范化包名: {name}-{version}-{platform}-{arch}.tar.gz"""
    name = project_id.replace('/', '_')
    return f"{name}-{version}-{platform}-{arch}.tar.gz"


def _collect_artifacts(src_dir: str) -> None:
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


def build_package(project_id: str, version: str, ver_path: str, manifest: dict, src_dir: str) -> None:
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
    
    # 组装包信息（SBOM 生成与 manifest 更新均依赖此结构）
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
    
    # === D4 SBOM CycloneDX 生成 ===
    sbom = _generate_sbom(project_id, version, pkg_info, manifest)
    sbom_file = os.path.join(packaging_dir, pkg_name.replace(".tar.gz", ".sbom.json"))
    save_text(sbom_file, json.dumps(sbom, ensure_ascii=False, indent=2))
    print_status(f"SBOM: {sbom_file} ({len(json.dumps(sbom))} bytes)", "OK")
    # ==============================
    
    # 更新 manifest
    manifest["build_config"]["package"] = pkg_info
    manifest_path = os.path.join(ver_path, "manifest.yaml")
    save_yaml(manifest_path, manifest)
    
    return pkg_info


# _format_size 已下沉到 io_helpers.py (顶部 re-import)

# ================================================================
#  D4 SBOM (CycloneDX) 生成
# ================================================================

def _generate_sbom(project_id: str, version: str, pkg_info, manifest: dict) -> None:
    """生成 CycloneDX 格式的 SBOM (Software Bill of Materials)

    CycloneDX v1.4 JSON 格式, 记录:
      - 包元数据 (名称/版本/许可证)
      - 依赖树 (从 cjpm.toml / manifest 提取)
      - 构建环境 (平台/工具链版本)
      - 哈希校验 (SHA256)

    参数:
        project_id: 项目 ID
        version: 版本号
        pkg_info: build_package 返回的包信息
        manifest: 项目 manifest

    返回:
        dict: CycloneDX v1.4 SBOM
    """
    from datetime import datetime, timezone

    name = project_id.split("/")[-1]
    cj_version = manifest.get("cangjie_version", "1.0.5")

    # 从 manifest 提取依赖
    dependencies = manifest.get("dependencies", [])
    if not dependencies:
        # 从 manifest.build_config 中提取
        dep_config = manifest.get("build_config", {}).get("dependencies", {})
        if dep_config:
            dependencies = [{"name": k, "version": v} for k, v in dep_config.items()]

    if not dependencies:
        # 从 build_config 的其他字段推断
        for key in ["stdx_version", "cangjie_version"]:
            val = manifest.get(key) or manifest.get("build_config", {}).get(key)
            if val:
                dependencies.append({"name": key.replace("_version", ""), "version": val})

    # 解析组件
    components = []
    # 主包作为首个组件
    components.append({
        "type": "library",
        "name": name,
        "version": version,
        "purl": f"pkg:cangjie/{project_id}@{version}",
        "sha256": pkg_info.get("sha256", ""),
        "author": manifest.get("author", ""),
        "licenses": [{"license": {"id": manifest.get("license", "MIT")}}],
    })

    # 依赖组件
    for dep in dependencies:
        d_name = dep.get("name", "?") if isinstance(dep, dict) else dep
        d_ver = dep.get("version", "*") if isinstance(dep, dict) else "*"
        components.append({
            "type": "library",
            "name": d_name,
            "version": d_ver,
            "purl": f"pkg:cangjie/{d_name}@{d_ver}",
        })

    # 构建 CycloneDX SBOM
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [{
                "vendor": "build_in_cangjie",
                "name": "cjc-run.py",
                "version": manifest.get("build_config", {}).get("cjc_version", "12.0"),
            }],
            "component": components[0] if components else {},
            "properties": [
                {"name": "build_in_cangjie:platform", "value": pkg_info.get("platform", "")},
                {"name": "build_in_cangjie:arch", "value": pkg_info.get("arch", "")},
                {"name": "build_in_cangjie:cangjie_version", "value": cj_version},
                {"name": "build_in_cangjie:artifact_count", "value": str(pkg_info.get("artifacts", 0))},
            ],
        },
        "components": components,
        "dependencies": [],
    }

    # 依赖关系: 主包 → 所有依赖
    dep_refs = [c["purl"] for c in components[1:]] if len(components) > 1 else []
    sbom["dependencies"].append({
        "ref": components[0]["purl"],
        "dependsOn": dep_refs,
    })

    return sbom


def cmd_package(args: list) -> None:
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
        from .steps.step8_package import _copy_to_cj_pkgs
        _copy_to_cj_pkgs(result)
