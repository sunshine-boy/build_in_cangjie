"""cjc/plugin_manager_core.py — 插件市场管理: 发现/元数据 (拆分阶段3: 自 plugin_manager.py 拆出)

机械拆分自 plugin_manager.py L44-134 (含常量 PLUGINS_DIR/DISABLED_DIR/MANIFEST_FILE/
_PLUGIN_REGISTRY_URL/PLUGIN_HOOK_TYPES/_PLUGIN_SPEC_TEMPLATE)。
下游 `from ..plugin_manager import _get_plugins/_load_plugin_manifest` (plugin_loader) +
`from cjc.plugin_manager import cmd_plugin` (cjc-run.py) 经壳 re-export 透传不变。
"""
import os
import re
import json

from .config import PROJECT_ROOT
from .utils import log_json
from .io_helpers import load_text, save_text


# ─── 常量 ───

PLUGINS_DIR = os.path.join(PROJECT_ROOT, "plugins")
DISABLED_DIR = os.path.join(PLUGINS_DIR, ".disabled")
MANIFEST_FILE = os.path.join(PLUGINS_DIR, "plugin.json")

# 插件注册表 URL (预留)
# 待定: 社区注册表 URL (当前使用本地目录)
_PLUGIN_REGISTRY_URL = ""

# 支持的钩子类型
PLUGIN_HOOK_TYPES = ["step", "verify", "package"]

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


# ─── 插件发现 ───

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


def _save_plugin_manifest(manifest: dict) -> None:
    """保存 plugins/plugin.json 清单"""
    save_text(MANIFEST_FILE, json.dumps(manifest, ensure_ascii=False, indent=2))


def _extract_hooks(filepath: str) -> None:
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


def _extract_steps(filepath: str) -> None:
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


def _extract_description(filepath: str) -> None:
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
