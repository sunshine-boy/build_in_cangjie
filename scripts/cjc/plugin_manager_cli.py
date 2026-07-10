"""cjc/plugin_manager_cli.py — 插件市场管理: CLI 入口 (拆分阶段3: 自 plugin_manager.py 拆出)

机械拆分自 plugin_manager.py L156-434 (cmd_plugin/_cmd_list/_fmt_hooks/_cmd_info/
_cmd_enable/_cmd_disable/_update_manifest_for/_cmd_install/_cmd_search/_cmd_create)。
下游 `from .plugin_manager import cmd_plugin` (cjc-run.py) 经壳 re-export 透传不变。
依赖 plugin_manager_core 的常量 + _get_plugins/_load_plugin_manifest/_save_plugin_manifest/
_extract_description/_format_size。
"""
import os
import sys

from .utils import print_status, format_step
from .io_helpers import save_text
from .http import http_get
from . import plugin_manager_core as _core
from .plugin_manager_core import (
    _get_plugins, _load_plugin_manifest, _save_plugin_manifest, _extract_description,
    _format_size,
)
# _core.PLUGINS_DIR/_core.DISABLED_DIR/MANIFEST_FILE/_core.PLUGIN_HOOK_TYPES/_core._PLUGIN_REGISTRY_URL 经 _core.* 引用
# (monkeypatch 改 plugin_manager_core._core.PLUGINS_DIR 能被 cli 内部 _core._core.PLUGINS_DIR 看到)


def cmd_plugin(args: list) -> None:
    """CLI: cjc-run.py plugin list|info|enable|disable|install|search|create"""
    if not args:
        print("用法: cjc-run.py plugin list|info|enable|disable|install|search|create")
        sys.exit(1)
    subcmd = args[0]
    rest = args[1:]
    if subcmd == "list":
        _cmd_list()
    elif subcmd == "info":
        _cmd_info(rest[0] if rest else None)
    elif subcmd == "enable":
        _cmd_enable(rest[0] if rest else None)
    elif subcmd == "disable":
        _cmd_disable(rest[0] if rest else None)
    elif subcmd == "install":
        _cmd_install(rest[0] if rest else None)
    elif subcmd == "search":
        _cmd_search(" ".join(rest) if rest else "")
    elif subcmd == "create":
        _cmd_create(rest[0] if rest else None)
    else:
        print(f"未知子命令: {subcmd}")
        print("  可用: list, info, enable, disable, install, search, create")


def _cmd_list():
    plugins = _get_plugins()
    en = [p for p in plugins.values() if p["enabled"]]
    dis = [p for p in plugins.values() if not p["enabled"]]
    print(format_step(f"插件市场 ({len(en)} 活跃 / {len(dis)} 禁用 / {len(plugins)} 总计)"))
    for p in sorted(en, key=lambda x: x["name"]):
        hooks = _fmt_hooks(p["hooks"])
        src = f"[{p.get('source','builtin')}]"
        print(f"    ✅ {p['name']:<20} {_format_size(p['size']):>6} {hooks:<30} {src}")
        if p.get("description"):
            print(f"       {p['description'][:60]}")
    for p in sorted(dis, key=lambda x: x["name"]):
        print(f"    ⬚ {p['name']:<20} {'':>6} [disabled]")
    print(f"\n  安装: cjc-run.py plugin install <url_or_path>")


def _fmt_hooks(hooks):
    parts = []
    for t in _core.PLUGIN_HOOK_TYPES:
        items = hooks.get(t, [])
        if items:
            parts.append(f"{t}={','.join(items)}")
    return " ".join(parts) if parts else "—"


def _cmd_info(name: str):
    if not name:
        print("用法: cjc-run.py plugin info <name>")
        return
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
    print(f"  版本:     {p.get('version', '—')}")
    print(f"  作者:     {p.get('author', '—')}")
    print(f"  来源:     {p.get('source', 'builtin')}")
    print(f"  描述:     {p.get('description', '—')}")
    for t in _core.PLUGIN_HOOK_TYPES:
        items = p.get("hooks", {}).get(t, [])
        if items:
            print(f"  @{t}:       {', '.join(items)}")


def _cmd_enable(name: str):
    fname = name if name.endswith(".py") else f"{name}.py"
    disabled_path = os.path.join(_core.DISABLED_DIR, fname)
    active_path = os.path.join(_core.PLUGINS_DIR, fname)
    if not os.path.exists(disabled_path):
        print(f"禁用区无此插件: {name}")
        return
    os.makedirs(_core.PLUGINS_DIR, exist_ok=True)
    os.rename(disabled_path, active_path)
    _update_manifest_for(name, enabled=True)
    print_status(f"插件已启用: {name}", "OK")


def _cmd_disable(name: str):
    if not name:
        print("用法: cjc-run.py plugin disable <name>")
        return
    fname = name if name.endswith(".py") else f"{name}.py"
    active_path = os.path.join(_core.PLUGINS_DIR, fname)
    if not os.path.exists(active_path):
        print(f"插件不存在: {name}")
        return
    os.makedirs(_core.DISABLED_DIR, exist_ok=True)
    os.rename(active_path, os.path.join(_core.DISABLED_DIR, fname))
    _update_manifest_for(name, enabled=False)
    print_status(f"插件已禁用: {name} → .disabled/", "OK")


def _update_manifest_for(name: str, enabled=True) -> None:
    """启用/禁用时自动更新 plugin.json"""
    manifest = _load_plugin_manifest()
    if name not in manifest:
        manifest[name] = {"enabled": enabled, "description": "", "source": "builtin"}
    manifest[name]["enabled"] = enabled
    _save_plugin_manifest(manifest)


def _cmd_install(src):
    """从 URL/本地路径安装第三方插件

    P1-2 安全加固:
      - 强制 HTTPS (拒绝明文 http://, 防中间人投毒)
      - 远程安装需用户确认 (第三方插件会被 import 执行, 有任意代码执行风险)
      - 提示来源与落盘路径
    """
    if not src:
        print("用法: cjc-run.py plugin install <url_or_path>")
        return
    # 支持: URL 下载, 本地 .py 文件, 本地目录
    if src.startswith(("http://", "https://", "cj-pkgs://")):
        # P1-2: 强制 HTTPS, 拒绝明文 HTTP (防中间人投毒插件代码)
        if src.startswith("http://"):
            print_status("拒绝明文 HTTP 安装源 (插件会被执行, 明文传输可被篡改)", "ERROR")
            print("  请使用 HTTPS: https://...")
            print("  如确需信任该源, 可先下载到本地再用本地路径安装")
            return
        # P1-2: 远程安装风险确认 (第三方 .py 被导入即执行任意代码)
        print_status(f"即将从远程安装并执行第三方插件: {src}", "WARN")
        print_status("插件代码将被 import 执行, 请确认来源可信", "WARN")
        try:
            confirm = input("  继续安装? [y/N]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            confirm = ""
        if confirm not in ("y", "yes"):
            print_status("已取消安装", "INFO")
            return
        print_status(f"从 {src} 下载插件...", "STEP")
        if src.startswith("https://"):
            try:
                fname = src.rstrip("/").split("/")[-1]
                if not fname.endswith(".py"):
                    fname += ".py"
                dest = os.path.join(_core.PLUGINS_DIR, fname)
                r = http_get(src, timeout=30)
                if not r["success"]:
                    print_status(f"下载失败: {r['error']}", "ERROR")
                    return
                content = r["data"].decode("utf-8")
                save_text(dest, content)
                print_status(f"插件已安装: {fname}", "OK")
            except (OSError, ValueError) as e:
                print_status(f"下载失败: {e}", "ERROR")
                return
        else:
            print_status(f"cj-pkgs 协议暂未开放, 请直接提供 .py URL", "WARN")
            return
    elif os.path.isfile(src):
        fname = os.path.basename(src)
        if not fname.endswith(".py"):
            print_status("仅支持 .py 插件文件", "ERROR")
            return
        import shutil
        shutil.copy2(src, os.path.join(_core.PLUGINS_DIR, fname))
        print_status(f"插件已安装: {fname}", "OK")
    elif os.path.isdir(src):
        # 目录模式: 复制所有 .py 文件
        import shutil
        count = 0
        for fn in os.listdir(src):
            if fn.endswith(".py"):
                shutil.copy2(os.path.join(src, fn), os.path.join(_core.PLUGINS_DIR, fn))
                count += 1
        if count:
            print_status(f"已安装 {count} 个插件从 {src}", "OK")
    else:
        print_status(f"源不存在: {src}", "ERROR")
        return

    # 更新 plugin.json 元数据
    manifest = _load_plugin_manifest()
    for fn in os.listdir(_core.PLUGINS_DIR):
        if fn.endswith(".py") and fn not in manifest:
            manifest[fn.replace(".py", "")] = {
                "source": "third-party", "description": _extract_description(os.path.join(_core.PLUGINS_DIR, fn))
            }
    _save_plugin_manifest(manifest)
    print_status("插件清单已更新", "OK")
    print(f"  查看: cjc-run.py plugin list")


def _cmd_search(query):
    """搜索插件注册表"""
    print(format_step(f"插件搜索: \"{query}\""))
    # 本地搜索
    plugins = _get_plugins()
    q = query.lower()
    matches = [p for p in plugins.values()
               if q in p["name"].lower() or q in p.get("description", "").lower()
               or any(q in t.lower() for t in p.get("tags", []))]
    if matches:
        print(f"\n  本地匹配 ({len(matches)}):")
        for p in sorted(matches, key=lambda x: x["name"]):
            print(f"    {p['name']:<20} {p.get('description', '')[:50]}")
    else:
        print("\n  本地无匹配")
    print(f"\n  社区: {_core._PLUGIN_REGISTRY_URL}")
    print(f"  安装社区插件: cjc-run.py plugin install <url>")


def _cmd_create(name: str) -> None:
    """脚手架生成新插件"""
    if not name:
        print("用法: cjc-run.py plugin create <name>")
        return
    import re as _re
    if not _re.match(r'^[a-zA-Z_][a-zA-Z0-9_]*$', name):
        print_status(f"无效插件名: {name} (字母数字下划线)", "ERROR")
        return
    fpath = os.path.join(_core.PLUGINS_DIR, f"{name}.py")
    if os.path.exists(fpath):
        print_status(f"插件已存在: {name}", "ERROR")
        return

    content = f'''"""
{name}.py — {name} 插件 (D3 插件市场)

插件清单 (plugins/plugin.json):
  {{{{ "{name}": {{
    "description": "{name} 插件描述",
    "version": "1.0.0", "author": "",
    "source": "builtin", "tags": []
  }} }}}}
"""

from cjc.driver import step
from cjc.utils import print_status


@step("Step11")
def {name}_step(ctx):
    """自定义构建步骤 (由 @step 注册到管线)"""
    print_status(f"执行: {name} 插件步骤", "STEP")
    print_status(f"插件 {name} 已注册到管线 — 请在该函数中实现自定义逻辑", "INFO")


# D3 新增钩子类型:
# @verify  — 注册到质量门禁验证阶段
# @package — 注册到打包阶段
#
# 示例:
# @verify("G6")
# def {name}_verify(ctx):
#     print_status("自定义门禁检查", "STEP")
#
# @package("post")
# def {name}_package(ctx):
#     print_status("打包后处理", "STEP")
'''
    save_text(fpath, content)

    # 更新 plugin.json
    manifest = _load_plugin_manifest()
    manifest[name] = {
        "description": f"{name} 插件描述",
        "version": "1.0.0", "author": "",
        "source": "builtin", "tags": [],
    }
    _save_plugin_manifest(manifest)

    print_status(f"插件已创建: {fpath}", "OK")
    print(f"  编辑插件: 编辑 {fpath}")
    print(f"  注册清单: plugin.json 已更新")
    print(f"  查看:     cjc-run.py plugin info {name}")
    print(f"  测试:     cjc-run.py build 中自动发现")
