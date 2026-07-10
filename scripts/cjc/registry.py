"""
cjc/registry.py - 项目注册与状态管理
处理 cjc-run.py init / status 命令
"""

import os
import sys

from .config import ARCHIVES_DIR, BUILD_CONTEXT_DIR, BUILD_STEPS
from .io_helpers import load_yaml, save_yaml, load_build_context, save_build_context
from .utils import format_step, print_status, timestamp, log_json


MANIFEST_TEMPLATE = {
    "id": "",
    "name": "",
    "description": "",
    "repo_url": "",
    "license": "MIT",
    "cangjie_version": "1.0.5",
    "platforms": [],
    "tags": [],
    "created_at": "",
    "build_status": "registered",
}

VERSION_MANIFEST_TEMPLATE = {
    "version": "",
    "cangjie_version": "1.0.5",
    "stdx_version": "1.0.5",
    "build_status": "registered",
    "build_config": {},
    "dependencies": [],
    "platform_results": {},
    "quality_gates": {"G0": "pending", "G1": "pending", "G2": "pending", "G3": "pending", "G4": "pending"},
    "notes": "",
}


def _resolve_project_path(project_id: str) -> str:
    """解析项目的归档路径

    遵循 SKILL.md R11/R12:
    - 4cj 项目: archives/{首字母}/{project_id}/
      如 "bc-java4cj" → archives/b/bc-java4cj/
    - 命名空间项目: "example/http-server" → archives/example/http-server/
    - 普通项目: "my-app" → archives/my-app/
    """
    if "/" in project_id:
        namespace, name = project_id.split("/", 1)
        return os.path.join(ARCHIVES_DIR, namespace, name)
    # 4cj 项目: 提取首字母作为目录
    if project_id.endswith("4cj"):
        first_letter = project_id[0].lower()
        return os.path.join(ARCHIVES_DIR, first_letter, project_id)
    return os.path.join(ARCHIVES_DIR, project_id)


def _check_environment():
    """P2-16: 注册前自动检查依赖工具可用性"""
    from .cmd import run_cmd
    print_status("环境依赖检查...", "STEP")
    tools = [
        ("python3", "Python 3.9+"),
        ("git", "Git"),
    ]
    missing = []
    for cmd, name in tools:
        r = run_cmd([cmd, "--version"], timeout=5)
        if r["success"]:
            ver = r["stdout"].split("\n")[0][:40]
            print_status(f"  ✅ {name}: {ver}", "OK")
        else:
            print_status(f"  ⚠️  {name}: 未找到 (部分功能受限)", "WARN")
            missing.append(name)
    return missing


def cmd_init(args: list) -> None:
    """注册新项目

    用法: cjc-run.py init <project_id> <version> [--template=lib|cli|ffi] [--check-env]
    示例: cjc-run.py init example/http-server 1.0.0
          cjc-run.py init example/my-cli 1.0.0 --template=cli
          cjc-run.py init example/mylib 1.0.0 --template=lib
          cjc-run.py init example/my-ffi 1.0.0 --template=ffi
    """
    if len(args) < 2:
        print("用法: cjc-run.py init <project_id> <version> [--template=lib|cli|ffi] [--check-env]")
        print("示例: cjc-run.py init example/http-server 1.0.0")
        print("      cjc-run.py init example/my-cli 1.0.0 --template=cli")
        print("      cjc-run.py init example/mylib 1.0.0 --template=lib")
        print("      cjc-run.py init example/my-ffi 1.0.0 --template=ffi")
        sys.exit(1)

    project_id = args[0]
    version = args[1]
    template = None
    check_env = False
    for a in args[2:]:
        if a.startswith("--template="):
            template = a.split("=", 1)[1]
        elif a == "--check-env":
            check_env = True

    print(format_step("Step 1: 项目注册"))

    # P2-16: 环境依赖检查
    if check_env:
        _check_environment()

    print(format_step("Step 1: 项目注册"))
    print_status(f"注册项目: {project_id} v{version}", "STEP")

    # 创建项目目录
    project_path = _resolve_project_path(project_id)
    version_path = os.path.join(project_path, version)

    force = "--force" in args
    if os.path.exists(version_path) and not force:
        print_status(f"版本目录已存在: {version_path}", "WARN")
        print("  使用 --force 跳过确认，直接覆盖")
        print("  或者: 删除目录后重新执行 init")
        sys.exit(1)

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

    # ─── D1 项目模板脚手架 ─────────────────────────────
    if template:
        _scaffold_from_template(project_id, version, version_path, template)
    else:
        # 无模板: 创建默认 README 和 notes
        _create_default_readme(project_id, version, version_path)
        _create_default_notes(project_id, version, version_path)

    print_status(f"项目注册完成", "OK")
    print(f"  项目路径: {project_path}")
    print(f"  版本路径: {version_path}")


# ─── D1 项目模板脚手架 ──────────────────────────────────

# P2-b Factory 模式修复: 各模板自带 placeholders 字段, 占位符表隔离防误伤。
# 此前 6 占位符全量替换, 模板 A 的占位符可能被模板 B 的替换规则误中。
# _replace_placeholders 缺省 placeholders 时用 _DEFAULT_PLACEHOLDERS 兜底 (兼容旧测试)。
_DEFAULT_PLACEHOLDERS = {
    "mylib4cj": "{project_name}4cj",
    "mycli": "{project_name}",
    "myffi4cj": "{project_name}4cj",
    "TODO: 一句话描述库功能": "{project_name} — Cangjie 库",
    "TODO: CLI 工具描述": "{project_name} — Cangjie CLI 工具",
    "TODO: FFI 绑定描述 (如 libfoo4cj)": "{project_name} — Cangjie FFI 绑定",
}

_TEMPLATE_MAP = {
    "lib": {
        "dir": "cjpm-lib",
        "desc": "Cangjie 库项目模板 (src/ + test/)",
        "placeholders": {
            "mylib4cj": "{project_name}4cj",
            "TODO: 一句话描述库功能": "{project_name} — Cangjie 库",
        },
    },
    "cli": {
        "dir": "cjpm-cli",
        "desc": "Cangjie CLI 命令行工具模板 (src/main.cj + [bin])",
        "placeholders": {
            "mycli": "{project_name}",
            "TODO: CLI 工具描述": "{project_name} — Cangjie CLI 工具",
        },
    },
    "ffi": {
        "dir": "cjpm-ffi",
        "desc": "Cangjie FFI 绑定模板 (src/ + native/)",
        "placeholders": {
            "myffi4cj": "{project_name}4cj",
            "TODO: FFI 绑定描述 (如 libfoo4cj)": "{project_name} — Cangjie FFI 绑定",
        },
    },
}


def _scaffold_from_template(project_id: str, version: str, version_path, template_name) -> None:
    """从模板目录复制文件到项目版本路径"""
    from .config import TEMPLATES_DIR
    import shutil

    template_info = _TEMPLATE_MAP.get(template_name)
    if not template_info:
        print_status(f"未知模板: {template_name} (可选: {', '.join(_TEMPLATE_MAP.keys())})", "WARN")
        _create_default_readme(project_id, version, version_path)
        _create_default_notes(project_id, version, version_path)
        return

    template_dir = os.path.join(TEMPLATES_DIR, template_info["dir"])
    if not os.path.isdir(template_dir):
        print_status(f"模板目录不存在: {template_dir}", "ERROR")
        return

    project_name = project_id.split("/")[-1]
    src_target = os.path.join(version_path, "src")
    os.makedirs(src_target, exist_ok=True)
    copied = 0

    for root, dirs, files in os.walk(template_dir):
        # 跳过 .gitkeep
        if '.gitkeep' in files:
            files.remove('.gitkeep')
        for fn in files:
            fp = os.path.join(root, fn)
            # 计算相对于模板目录的路径
            rel = os.path.relpath(fp, template_dir)
            # 移除顶层模板目录名 (如 cjpm-lib/) 前缀
            parts = rel.split(os.sep)
            rel_clean = os.sep.join(parts[1:]) if len(parts) > 1 else parts[0]

            if fn == "cjpm.toml":
                target = os.path.join(version_path, "cjpm.toml")
            elif fn.endswith(".cj") or fn.endswith(".cangjie"):
                target = os.path.join(src_target, rel_clean)
            else:
                target = os.path.join(version_path, rel_clean)

            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copy2(fp, target)

            # 替换占位符 (P2-b: 优先用模板自带 placeholders, 避模板间误伤)
            if fn in ("cjpm.toml", "README.md") or fn.endswith((".cj", ".cangjie")):
                _replace_placeholders(target, project_name,
                                        placeholders=template_info.get("placeholders"))
            copied += 1

    print_status(f"模板 {template_name}: 已生成 {copied} 个文件", "OK")
    print(f"  描述: {template_info['desc']}")
    print(f"  使用: cjc-run.py build {project_id} {version}")

    # 更新 manifest src_dir
    manifest_path = os.path.join(version_path, "manifest.yaml")
    if os.path.exists(manifest_path):
        m = load_yaml(manifest_path)
        m.setdefault("build_config", {})["src_dir"] = src_target
        m["build_config"]["template"] = template_name
        save_yaml(manifest_path, m)

    # 创建 notes.md
    _create_default_notes(project_id, version, version_path)


def _replace_placeholders(filepath: str, project_name, placeholders=None) -> None:
    """替换模板文件中的占位符 (P2-b: 接收 placeholders 隔离表)

    Args:
        placeholders: {old: new_pattern} 字典, new_pattern 含 {project_name} 占位;
                      缺省用 _DEFAULT_PLACEHOLDERS (兼容旧 2 参数调用)
    """
    try:
        content = open(filepath, 'r', encoding='utf-8').read()
        table = placeholders if placeholders is not None else _DEFAULT_PLACEHOLDERS
        replacements = {
            old: new_tpl.format(project_name=project_name) if "{project_name}" in new_tpl else new_tpl
            for old, new_tpl in table.items()
        }
        for old, new in replacements.items():
            content = content.replace(old, new)
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)
    except (OSError, ValueError) as e:
        log_json("error", {"phase": "registry", "action": "template_fill", "filepath": filepath, "error": str(e)})
        print_status(f"模板填充失败: {e}", "WARN")


def _create_default_readme(project_id: str, version: str, version_path) -> None:
    """创建默认 README"""
    readme_path = os.path.join(version_path, "README.md")
    if not os.path.exists(readme_path):
        with open(readme_path, "w", encoding="utf-8") as f:
            f.write(f"# {project_id} v{version}\n\n")
            f.write(f"注册时间: {timestamp()}\n\n")
            f.write("## 构建命令\n\n```bash\ncjc-run.py build {project_id} {version}\n```\n")


def _create_default_notes(project_id: str, version: str, version_path) -> None:
    """创建默认适配笔记"""
    notes_path = os.path.join(version_path, "notes.md")
    if not os.path.exists(notes_path):
        with open(notes_path, "w", encoding="utf-8") as f:
            f.write(f"# {project_id} v{version} 适配笔记\n\n")
            f.write("## 环境信息\n\n- 仓颉版本: \n- 平台: \n- stdx 版本: \n\n")
            f.write("## 踩坑记录\n\n<!-- 编译过程中遇到的问题和解决方案 -->\n\n")


def cmd_status(args: list) -> None:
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
