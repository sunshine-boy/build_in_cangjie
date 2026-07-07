"""cjc/plugin_manager.py — 插件市场管理 (D3 增强) (拆分阶段3: 叶模块 re-export 売)

机械拆分后本文件仅保留 re-export, 下游引用不变:
  - cjc-run.py `from cjc.plugin_manager import cmd_plugin`
  - tests/test_plugin_manager.py `from cjc.plugin_manager import ...` + monkeypatch 设壳上
真实定义迁移到:
  - plugin_manager_core.py: _get_plugins/_load_plugin_manifest/_save_plugin_manifest/
                          _extract_hooks/_extract_steps/_extract_description
                          (+ PLUGINS_DIR/DISABLED_DIR/MANIFEST_FILE/_PLUGIN_REGISTRY_URL/
                             PLUGIN_HOOK_TYPES/_PLUGIN_SPEC_TEMPLATE 常量)
  - plugin_manager_cli.py: cmd_plugin/_cmd_list/_fmt_hooks/_cmd_info/_cmd_enable/
                          _cmd_disable/_update_manifest_for/_cmd_install/_cmd_search/_cmd_create
"""
from .plugin_manager_core import (
    _get_plugins, _load_plugin_manifest, _save_plugin_manifest,
    _extract_hooks, _extract_steps, _extract_description,
    PLUGINS_DIR, DISABLED_DIR, MANIFEST_FILE, _PLUGIN_REGISTRY_URL,
    PLUGIN_HOOK_TYPES, _PLUGIN_SPEC_TEMPLATE,
)
from .plugin_manager_cli import (
    cmd_plugin, _cmd_list, _fmt_hooks, _cmd_info, _cmd_enable, _cmd_disable,
    _update_manifest_for, _cmd_install, _cmd_search, _cmd_create,
)
