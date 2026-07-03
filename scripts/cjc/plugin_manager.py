"""
cjc/plugin_manager.py — 插件市场管理
=====================================
cjc-run.py plugin list|info|enable|disable

管理 plugins/ 目录下的插件: 发现/列表/启用/禁用/元数据
"""

import os
import sys
from .config import PROJECT_ROOT
from .utils import print_status, format_step


PLUGINS_DIR = os.path.join(PROJECT_ROOT, "plugins")
DISABLED_DIR = os.path.join(PLUGINS_DIR, ".disabled")
PLUGIN_MANIFEST = os.path.join(PLUGINS_DIR, "manifest.json")


def _get_plugins():
    """扫描所有可用插件 (包括禁用的)"""
    plugins = {}

    # 活跃插件
    for fname in sorted(os.listdir(PLUGINS_DIR)):
        if fname.startswith("_") or fname.startswith(".") or not fname.endswith(".py"):
            continue
        fpath = os.path.join(PLUGINS_DIR, fname)
        plugins[fname] = {
            "name": fname.replace(".py", ""),
            "path": fpath,
            "enabled": True,
            "size": os.path.getsize(fpath),
            "steps": _extract_steps(fpath),
            "description": _extract_description(fpath),
        }

    # 禁用的插件
    if os.path.isdir(DISABLED_DIR):
        for fname in sorted(os.listdir(DISABLED_DIR)):
            if not fname.endswith(".py"):
                continue
            fpath = os.path.join(DISABLED_DIR, fname)
            plugins[fname] = {
                "name": fname.replace(".py", ""),
                "path": fpath,
                "enabled": False,
                "size": os.path.getsize(fpath),
                "steps": _extract_steps(fpath),
                "description": _extract_description(fpath),
            }

    return plugins


def _extract_steps(filepath):
    """从插件文件中提取 @step 注册的步骤名"""
    steps = []
    try:
        with open(filepath) as f:
            content = f.read()
        import re
        for match in re.finditer(r'@step\(["\']([^"\']+)["\']\)', content):
            steps.append(match.group(1))
    except Exception:
        pass
    return steps


def _extract_description(filepath):
    """从插件文件 docstring 提取描述"""
    try:
        with open(filepath) as f:
            content = f.read()
        # 取第一行注释作为描述
        for line in content.split("\n"):
            line = line.strip()
            if line.startswith("# ") and len(line) > 3:
                return line[2:].strip()
        # 回退: 取 module docstring 第一行
        import ast
        tree = ast.parse(content)
        doc = ast.get_docstring(tree)
        if doc:
            return doc.split("\n")[0].strip()
    except Exception:
        pass
    return ""


def _format_size(size):
    if size < 1024:
        return f"{size}B"
    return f"{size / 1024:.1f}KB"


def cmd_plugin(args):
    """CLI: cjc-run.py plugin list|info|enable|disable"""
    subcmd = args[0] if args else "list"
    name = args[1] if len(args) > 1 else None

    if subcmd == "list":
        _cmd_list()
    elif subcmd == "info" and name:
        _cmd_info(name)
    elif subcmd == "enable" and name:
        _cmd_enable(name)
    elif subcmd == "disable" and name:
        _cmd_disable(name)
    else:
        print("用法: cjc-run.py plugin list|info <name>|enable <name>|disable <name>")


def _cmd_list():
    plugins = _get_plugins()
    enabled = [p for p in plugins.values() if p["enabled"]]
    disabled = [p for p in plugins.values() if not p["enabled"]]

    print(format_step("插件市场"))
    print(f"  活跃: {len(enabled)}  |  禁用: {len(disabled)}  |  总计: {len(plugins)}")
    print()

    if enabled:
        print("  ▸ 活跃插件:")
        for p in sorted(enabled, key=lambda x: x["name"]):
            steps = ", ".join(p["steps"]) if p["steps"] else "无步骤"
            desc = p["description"] or ""
            marker = f"  [{steps}]" if p["steps"] else ""
            print(f"    ✅ {p['name']:<25} {_format_size(p['size']):>6}{marker}")
            if desc:
                print(f"       {desc[:60]}")

    if disabled:
        print()
        print("  ▸ 已禁用:")
        for p in sorted(disabled, key=lambda x: x["name"]):
            print(f"    ⬚ {p['name']:<25} {_format_size(p['size']):>6}")


def _cmd_info(name):
    plugins = _get_plugins()
    fname = name if name.endswith(".py") else f"{name}.py"
    p = plugins.get(fname)

    if not p:
        print(f"插件不存在: {name}")
        return

    print(format_step(f"插件: {p['name']}"))
    print(f"  文件:     {p['path']}")
    print(f"  状态:     {'✅ 启用' if p['enabled'] else '⬚ 禁用'}")
    print(f"  大小:     {_format_size(p['size'])}")
    print(f"  描述:     {p['description'] or '—'}")
    print(f"  注册步骤: {', '.join(p['steps']) if p['steps'] else '无'}")


def _cmd_enable(name):
    fname = name if name.endswith(".py") else f"{name}.py"
    disabled_path = os.path.join(DISABLED_DIR, fname)
    active_path = os.path.join(PLUGINS_DIR, fname)
    if not os.path.exists(disabled_path):
        print(f"禁用区无此插件: {name}")
        return
    os.makedirs(PLUGINS_DIR, exist_ok=True)
    os.rename(disabled_path, active_path)
    print_status(f"插件已启用: {name}", "OK")


def _cmd_disable(name):
    fname = name if name.endswith(".py") else f"{name}.py"
    active_path = os.path.join(PLUGINS_DIR, fname)
    if not os.path.exists(active_path):
        print(f"插件不存在: {name}")
        return
    os.makedirs(DISABLED_DIR, exist_ok=True)
    os.rename(active_path, os.path.join(DISABLED_DIR, fname))
    print_status(f"插件已禁用: {name} → .disabled/", "OK")
