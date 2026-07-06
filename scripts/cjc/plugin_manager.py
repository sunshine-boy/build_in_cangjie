"""
cjc/plugin_manager.py — 插件市场管理 (D3 增强)
=================================================
cjc-run.py plugin list|info|enable|disable|install|search|create

管理 plugins/ 目录下的插件: 发现/列表/启用/禁用/元数据
D3 新增:
  - plugin.json 清单: 元数据 + 钩子类型 + 来源追踪
  - plugin install: 从 URL / 本地包安装第三方插件
  - plugin search: 搜索插件注册表
  - plugin create: 脚手架生成新插件
  - @verify / @package 钩子支持 (除 @step 外)

边界契约 (P6 审查问题4): 本模块与 plugin_loader.py 职责切分 —
  plugin_manager (本文件) = 市场管理 CLI:   list/info/enable/disable/install/search/create
  plugin_loader            = 运行时加载器:   importlib 动态发现 + @step 注册副作用
两者无交叉调用, manager 是独立 CLI 入口, loader 被 driver.cmd_build 调。
新读者勿被一字之差的命名混: 想改「插件市场 CLI」→ manager; 想改「插件能否被发现」→ loader。
"""

import os
import sys
import json
import re
from .config import PROJECT_ROOT
from .utils import print_status, format_step, log_json
from .io_helpers import save_text, load_text
from .http import http_get
from .cmd import run_cmd


PLUGINS_DIR = os.path.join(PROJECT_ROOT, "plugins")
DISABLED_DIR = os.path.join(PLUGINS_DIR, ".disabled")
MANIFEST_FILE = os.path.join(PLUGINS_DIR, "plugin.json")

# 插件注册表 URL (预留)
# 待定: 社区注册表 URL (当前使用本地目录)
_PLUGIN_REGISTRY_URL = ""

# 支持的钩子类型
PLUGIN_HOOK_TYPES = ["step", "verify", "package"]


def _get_plugins():
    """扫描所有可用插件 (包括禁用的), 含 plugin.json 元数据"""
    plugins = {}
    manifest_data = _load_plugin_manifest()

    for base_dir, enabled_flag in [(PLUGINS_DIR, True), (DISABLED_DIR, False)]:
        if not os.path.isdir(base_dir):
            continue
        for fname in sorted(os.listdir(base_dir)):
            if fname.startswith("_") or fname.startswith(".") or not fname.endswith(".py"):
                continue
            fpath = os.path.join(base_dir, fname)
            pname = fname.replace(".py", "")
            # 优先使用 plugin.json 中的元数据
            meta = manifest_data.get(pname, {})
            plugins[fname] = {
                "name": pname,
                "path": fpath,
                "enabled": enabled_flag,
                "size": os.path.getsize(fpath),
                "hooks": _extract_hooks(fpath),
                "description": meta.get("description", _extract_description(fpath)),
                "version": meta.get("version", "0.1.0"),
                "author": meta.get("author", ""),
                "source": meta.get("source", "builtin"),
                "tags": meta.get("tags", []),
            }
    return plugins


def _load_plugin_manifest():
    """加载 plugins/plugin.json 清单"""
    if os.path.exists(MANIFEST_FILE):
        try:
            return json.loads(load_text(MANIFEST_FILE))
        except (OSError, ValueError) as e:
            log_json("plugin_warn", {"action": "load_manifest", "error": str(e)})
    return {}


def _save_plugin_manifest(manifest):
    """保存 plugins/plugin.json 清单"""
    save_text(MANIFEST_FILE, json.dumps(manifest, ensure_ascii=False, indent=2))


def _extract_hooks(filepath):
    """从插件文件中提取所有钩子: @step / @verify / @package"""
    hooks = {"step": [], "verify": [], "package": []}
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
        for hook_type in PLUGIN_HOOK_TYPES:
            pattern = fr'@{hook_type}\(["\']([^"\']+)["\']\)'
            hooks[hook_type] = re.findall(pattern, content)
    except (OSError, ValueError) as e:
        log_json("plugin_warn", {"action": "extract_hooks", "file": filepath, "error": str(e)})
    # 合并非空
    return {k: v for k, v in hooks.items() if v}


def _extract_steps(filepath):
    """从插件文件中提取 @step 注册的步骤名"""
    steps = []
    try:
        with open(filepath) as f:
            content = f.read()
        import re
        for match in re.finditer(r'@step\(["\']([^"\']+)["\']\)', content):
            steps.append(match.group(1))
    except Exception as e:
        log_json("plugin_warn", {"action": "extract_steps", "file": filepath, "error": str(e)})
    return steps


def _extract_description(filepath):
    """从插件文件 docstring 提取描述"""
    try:
        with open(filepath) as f:
            content = f.read()
        for line in content.split("\n"):
            line = line.strip()
            if line.startswith("# ") and len(line) > 3:
                return line[2:].strip()
        import ast
        tree = ast.parse(content)
        doc = ast.get_docstring(tree)
        if doc:
            return doc.split("\n")[0].strip()
    except Exception as e:
        log_json("plugin_warn", {"action": "extract_description", "file": filepath, "error": str(e)})
    return ""


# plugin.json 模板
_PLUGIN_SPEC_TEMPLATE = """\
{{
  "{name}": {{
    "description": "{desc}",
    "version": "1.0.0",
    "author": "",
    "source": "builtin",
    "tags": [],
    "hooks": ["step", "verify", "package"],
    "compat": ">=1.0.5"
  }}
}}"""


# N1 下沉: _format_size 统一到 io_helpers.py (二副本消除, 采用五级版)
from .io_helpers import _format_size


def cmd_plugin(args):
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
    for t in PLUGIN_HOOK_TYPES:
        items = hooks.get(t, [])
        if items:
            parts.append(f"{t}={','.join(items)}")
    return " ".join(parts) if parts else "—"


def _cmd_info(name):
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
    for t in PLUGIN_HOOK_TYPES:
        items = p.get("hooks", {}).get(t, [])
        if items:
            print(f"  @{t}:       {', '.join(items)}")


def _cmd_enable(name):
    fname = name if name.endswith(".py") else f"{name}.py"
    disabled_path = os.path.join(DISABLED_DIR, fname)
    active_path = os.path.join(PLUGINS_DIR, fname)
    if not os.path.exists(disabled_path):
        print(f"禁用区无此插件: {name}")
        return
    os.makedirs(PLUGINS_DIR, exist_ok=True)
    os.rename(disabled_path, active_path)
    _update_manifest_for(name, enabled=True)
    print_status(f"插件已启用: {name}", "OK")


def _cmd_disable(name):
    if not name:
        print("用法: cjc-run.py plugin disable <name>")
        return
    fname = name if name.endswith(".py") else f"{name}.py"
    active_path = os.path.join(PLUGINS_DIR, fname)
    if not os.path.exists(active_path):
        print(f"插件不存在: {name}")
        return
    os.makedirs(DISABLED_DIR, exist_ok=True)
    os.rename(active_path, os.path.join(DISABLED_DIR, fname))
    _update_manifest_for(name, enabled=False)
    print_status(f"插件已禁用: {name} → .disabled/", "OK")


def _update_manifest_for(name, enabled=True):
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
                dest = os.path.join(PLUGINS_DIR, fname)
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
        shutil.copy2(src, os.path.join(PLUGINS_DIR, fname))
        print_status(f"插件已安装: {fname}", "OK")
    elif os.path.isdir(src):
        # 目录模式: 复制所有 .py 文件
        import shutil
        count = 0
        for fn in os.listdir(src):
            if fn.endswith(".py"):
                shutil.copy2(os.path.join(src, fn), os.path.join(PLUGINS_DIR, fn))
                count += 1
        if count:
            print_status(f"已安装 {count} 个插件从 {src}", "OK")
    else:
        print_status(f"源不存在: {src}", "ERROR")
        return

    # 更新 plugin.json 元数据
    manifest = _load_plugin_manifest()
    for fn in os.listdir(PLUGINS_DIR):
        if fn.endswith(".py") and fn not in manifest:
            manifest[fn.replace(".py", "")] = {
                "source": "third-party", "description": _extract_description(os.path.join(PLUGINS_DIR, fn))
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
    print(f"\n  社区: {_PLUGIN_REGISTRY_URL}")
    print(f"  安装社区插件: cjc-run.py plugin install <url>")


def _cmd_create(name):
    """脚手架生成新插件"""
    if not name:
        print("用法: cjc-run.py plugin create <name>")
        return
    import re as _re
    if not _re.match(r'^[a-zA-Z_][a-zA-Z0-9_]*$', name):
        print_status(f"无效插件名: {name} (字母数字下划线)", "ERROR")
        return
    fpath = os.path.join(PLUGINS_DIR, f"{name}.py")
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
    print_status("TODO: 实现插件逻辑", "WARN")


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
