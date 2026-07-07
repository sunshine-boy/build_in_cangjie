"""
cjc/plugin_loader.py - plugins/ 目录外部步骤插件自动发现
========================================================

从 driver.py 拆出，负责:
  - 扫描 plugins/ 目录下的 .py 文件
  - 动态导入插件模块 (importlib.util)
  - 插件中用 @step 装饰器的函数会自动注册到 driver._STEP_HANDLERS
  - 同步更新 BUILD_STEPS 让新步骤出现在管线清单中

边界契约 (P6 审查问题4): 本模块与 plugin_manager.py 职责切分 —
  plugin_loader  (本文件) = 运行时加载器: importlib 动态发现 + @step 注册副作用
  plugin_manager            = 市场管理 CLI:   list/info/enable/disable/install/search/create
两者无交叉调用, loader 被 driver.cmd_build 调, manager 是独立 CLI 入口。
新读者勿被一字之差的命名混: 想改「插件能否被发现」→ loader; 想改「插件市场 CLI」→ manager。

依赖注入设计:
  插件通过 `from cjc.driver import step` 使用装饰器，@step 会写入
  driver._STEP_HANDLERS。本模块需要读取该字典以发现新注册的步骤，
  故 step_handlers 作为参数从 driver 注入，避免循环导入。
"""

import os
import importlib.util

from .config import PROJECT_ROOT, BUILD_STEPS
from .utils import print_status


def discover_plugins(step_handlers):
    """自动发现 plugins/ 目录下的外部步骤插件

    插件文件格式 (plugins/my_plugin.py):
        from cjc.driver import step

        @step("Step11")
        def my_custom_step(ctx):
            \\\"\\\"\\\"自定义步骤: ... \\\"\\\"\\\"
            print_status("执行自定义步骤...", "STEP")

    发现后插件中 @step 注册的函数已进入 step_handlers，
    同时同步到 BUILD_STEPS 让其出现在管线清单中。

    Args:
        step_handlers: driver._STEP_HANDLERS 字典引用
                       (插件 @step 装饰器会写入此字典)

    Returns:
        int: 新发现插件数; 若 plugins/ 目录不存在返回 None
    """
    plugins_dir = os.path.join(PROJECT_ROOT, "plugins")
    if not os.path.isdir(plugins_dir):
        return None

    discovered = 0
    for fname in sorted(os.listdir(plugins_dir)):
        if fname.startswith("_") or not fname.endswith(".py"):
            continue
        mod_path = os.path.join(plugins_dir, fname)
        try:
            # 动态导入插件模块
            spec = importlib.util.spec_from_file_location(
                f"plugins.{fname[:-3]}", mod_path
            )
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                # 插件中用了 @step 装饰器的函数已自动注册到 step_handlers
                # 同时更新 BUILD_STEPS
                for key in list(step_handlers.keys()):
                    if key not in BUILD_STEPS:
                        BUILD_STEPS[key] = f"插件: {fname[:-3]}"
                        discovered += 1
                        print_status(f"发现插件: {fname} → {key}", "INFO")
        except Exception as e:
            print_status(f"插件加载失败 {fname}: {e}", "WARN")

    return discovered
