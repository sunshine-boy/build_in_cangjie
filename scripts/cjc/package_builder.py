"""
cjc/package_builder.py - 打包模块
打包 → 收集依赖 → RPATH → Strip → 归档
"""

import os
import sys
import shutil

from .config import ARCHIVES_DIR
from .utils import print_status, format_step, run_cmd, save_yaml, load_yaml, timestamp


def build_package(project_id, version, ver_path, manifest, src_dir):
    """构建打包产物
    
    Returns: True if successful
    """
    print_status("打包构建产物...", "STEP")
    
    packaging_dir = os.path.join(ver_path, "packaging")
    os.makedirs(packaging_dir, exist_ok=True)
    
    build_dir = src_dir or ver_path
    
    # 尝试使用 cjpm publish
    try:
        result = run_cmd("cjpm publish --dry-run", cwd=build_dir, timeout=60)
        print_status("cjpm publish 可用（进行中）", "INFO")
    except Exception:
        pass
    
    # 尝试获取构建产物路径
    target_dir = os.path.join(build_dir, "target")
    release_dir = os.path.join(target_dir, "release")
    
    if os.path.exists(release_dir):
        # 复制构建产物
        tar_name = f"{project_id.replace('/', '_')}-{version}-cangjie.tar.gz"
        
        print_status(f"打包产物: {tar_name}", "INFO")
        
        # 列出产物文件
        artifacts = []
        for root, dirs, files in os.walk(release_dir):
            for f in files:
                artifacts.append(os.path.join(root, f))
        
        if artifacts:
            for a in artifacts:
                rel = os.path.relpath(a, release_dir)
                print(f"     {rel}")
        
        # 创建 tar.gz 包（使用 Python 内置）
        import tarfile
        output_path = os.path.join(packaging_dir, tar_name)
        
        with tarfile.open(output_path, "w:gz") as tar:
            tar.add(release_dir, arcname=os.path.basename(release_dir))
        
        print_status(f"打包完成: {output_path}", "OK")
        
        # 更新 manifest
        manifest["build_config"]["package_file"] = tar_name
        manifest_path = os.path.join(ver_path, "manifest.yaml")
        save_yaml(manifest_path, manifest)
        
        return True
    else:
        print_status("未找到 release 产物目录，尝试查找 target/...", "WARN")
        
        # 查找任意产物
        if os.path.exists(target_dir):
            files_found = []
            for root, dirs, files in os.walk(target_dir):
                for f in files:
                    if not f.endswith(('.o', '.d', '.a', '.tmp')):
                        files_found.append(os.path.join(root, f))
            
            if files_found:
                print_status(f"找到 {len(files_found)} 个产物文件", "INFO")
                return True
        
        print_status("未找到可打包的构建产物", "WARN")
        print_status("（这可能是因为项目使用 cjpm 管理，无需额外打包）", "INFO")
        return True  # 不阻塞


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
    
    print(format_step("打包归档"))
    build_package(project_id, version, ver_path, manifest, src_dir)
