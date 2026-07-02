"""
cjc/registry.py - 项目注册与状态管理
处理 cjc-run.py init / status 命令
"""

import os
import sys

from .config import ARCHIVES_DIR, BUILD_CONTEXT_DIR, BUILD_STEPS
from .utils import load_yaml, save_yaml, load_build_context, save_build_context
from .utils import format_step, print_status, timestamp


MANIFEST_TEMPLATE = {
    "id": "",
    "name": "",
    "description": "",
    "repo_url": "",
    "license": "MIT",
    "cangjie_version": "1.0.0",
    "platforms": [],
    "tags": [],
    "created_at": "",
    "build_status": "registered",
}

VERSION_MANIFEST_TEMPLATE = {
    "version": "",
    "cangjie_version": "1.0.0",
    "stdx_version": "1.0.0",
    "build_status": "registered",
    "build_config": {},
    "dependencies": [],
    "platform_results": {},
    "quality_gates": {"G0": "pending", "G1": "pending", "G2": "pending", "G3": "pending", "G4": "pending"},
    "notes": "",
}


def _resolve_project_path(project_id):
    """解析项目的归档路径
    
    project_id 格式: "namespace/project" 或 "project"
    如: "example/http-server" → archives/example/http-server/
        "my-app"             → archives/my-app/
    """
    if "/" in project_id:
        namespace, name = project_id.split("/", 1)
        return os.path.join(ARCHIVES_DIR, namespace, name)
    return os.path.join(ARCHIVES_DIR, project_id)


def cmd_init(args):
    """注册新项目
    
    用法: cjc-run.py init <project_id> <version>
    示例: cjc-run.py init example/http-server 1.0.0
    """
    if len(args) < 2:
        print("用法: cjc-run.py init <project_id> <version>")
        print("示例: cjc-run.py init example/http-server 1.0.0")
        sys.exit(1)

    project_id = args[0]
    version = args[1]
    
    print(format_step("Step 1: 项目注册"))
    print_status(f"注册项目: {project_id} v{version}", "STEP")
    
    # 创建项目目录
    project_path = _resolve_project_path(project_id)
    version_path = os.path.join(project_path, version)
    
    if os.path.exists(version_path):
        print_status(f"版本目录已存在: {version_path}", "WARN")
        choice = input("  是否覆盖？(y/N): ").strip().lower()
        if choice != "y":
            print_status("取消注册", "INFO")
            return
    
    # 创建目录
    os.makedirs(version_path, exist_ok=True)
    for subdir in ["patches", "packaging", "reports"]:
        os.makedirs(os.path.join(version_path, subdir), exist_ok=True)
    
    # 创建项目级 manifest
    manifest = dict(MANIFEST_TEMPLATE)
    manifest["id"] = project_id
    manifest["name"] = project_id.split("/")[-1]
    manifest["created_at"] = timestamp()
    
    project_manifest_path = os.path.join(project_path, "manifest.yaml")
    if not os.path.exists(project_manifest_path):
        save_yaml(project_manifest_path, manifest)
    else:
        print_status("项目 manifest 已存在，跳过", "WARN")
    
    # 创建版本级 manifest
    ver_manifest = dict(VERSION_MANIFEST_TEMPLATE)
    ver_manifest["version"] = version
    
    ver_manifest_path = os.path.join(version_path, "manifest.yaml")
    save_yaml(ver_manifest_path, ver_manifest)
    
    # 创建 README
    readme_path = os.path.join(version_path, "README.md")
    if not os.path.exists(readme_path):
        with open(readme_path, "w", encoding="utf-8") as f:
            f.write(f"# {project_id} v{version}\n\n")
            f.write(f"注册时间: {timestamp()}\n\n")
            f.write("## 构建命令\n\n```bash\ncjc-run.py build {project_id} {version}\n```\n")
    
    # 创建适配笔记模板
    notes_path = os.path.join(version_path, "notes.md")
    if not os.path.exists(notes_path):
        with open(notes_path, "w", encoding="utf-8") as f:
            f.write(f"# {project_id} v{version} 适配笔记\n\n")
            f.write("## 环境信息\n\n- 仓颉版本: \n- 平台: \n- stdx 版本: \n\n")
            f.write("## 踩坑记录\n\n<!-- 编译过程中遇到的问题和解决方案 -->\n\n")
    
    print_status(f"项目注册完成", "OK")
    print(f"  项目路径: {project_path}")
    print(f"  版本路径: {version_path}")


def cmd_status(args):
    """查看构建状态
    
    用法: cjc-run.py status <project_id> [version]
    """
    if not args:
        print("用法: cjc-run.py status <project_id> [version]")
        sys.exit(1)
    
    project_id = args[0]
    version = args[1] if len(args) > 1 else None
    
    project_path = _resolve_project_path(project_id)
    
    if not os.path.exists(project_path):
        print_status(f"项目未注册: {project_id}", "ERROR")
        return
    
    # 列出所有版本
    versions = [d for d in os.listdir(project_path) 
                if os.path.isdir(os.path.join(project_path, d)) and not d.startswith(".")]
    
    if version:
        versions = [v for v in versions if v == version]
        if not versions:
            print_status(f"版本不存在: {version}", "ERROR")
            return
    
    print(format_step("构建状态"))
    
    for ver in sorted(versions):
        ver_path = os.path.join(project_path, ver)
        manifest_path = os.path.join(ver_path, "manifest.yaml")
        
        if os.path.exists(manifest_path):
            data = load_yaml(manifest_path)
            status = data.get("build_status", "unknown")
            qg = data.get("quality_gates", {})
            g0 = qg.get("G0", "?")
            g1 = qg.get("G1", "?")
            
            ctx = load_build_context(project_id, ver)
            current_step = ctx.get("CURRENT_STEP", "N/A")
            
            icon = {"success": "✅", "partial": "🟡", "built": "🔵", "failed": "❌", "building": "🔄"}.get(status, "⬚")
            print(f"  {icon} {project_id} v{ver}")
            print(f"     状态: {status} | 当前步骤: {current_step} | G0:{g0} G1:{g1}")
        else:
            print(f"  ⬚ {project_id} v{ver} — 无 manifest")
