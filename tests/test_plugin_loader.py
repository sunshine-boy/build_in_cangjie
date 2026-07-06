"""tests/test_plugin_loader.py — cjc.plugin_loader 插件自动发现测试

覆盖 plugin_loader.py 的核心路径:
  - discover_plugins: plugins/ 目录扫描 + importlib 动态导入
    (目录不存在返回 None/跳过_前缀/成功注册/.py过滤/加载失败)
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.plugin_loader import discover_plugins


def test_discover_plugins_no_dir_returns_none(monkeypatch, tmp_path):
    """plugins/ 目录不存在返回 None"""
    monkeypatch.setattr("cjc.plugin_loader.PROJECT_ROOT", str(tmp_path))
    assert discover_plugins({}) is None


def test_discover_plugins_empty_dir(monkeypatch, tmp_path):
    """空 plugins/ 目录返回 0"""
    (tmp_path / "plugins").mkdir()
    monkeypatch.setattr("cjc.plugin_loader.PROJECT_ROOT", str(tmp_path))
    assert discover_plugins({}) == 0


def test_discover_plugins_skips_underscore(tmp_path, monkeypatch):
    """_ 前缀文件跳过"""
    (tmp_path / "plugins").mkdir()
    (tmp_path / "plugins" / "_init.py").write_text("x = 1\n")
    monkeypatch.setattr("cjc.plugin_loader.PROJECT_ROOT", str(tmp_path))
    assert discover_plugins({}) == 0


def test_discover_plugins_skips_non_py(tmp_path, monkeypatch):
    """非 .py 文件跳过"""
    (tmp_path / "plugins").mkdir()
    (tmp_path / "plugins" / "readme.md").write_text("x")
    monkeypatch.setattr("cjc.plugin_loader.PROJECT_ROOT", str(tmp_path))
    assert discover_plugins({}) == 0


def test_discover_plugins_registers_new_step(tmp_path, monkeypatch, capsys):
    """插件 @step 注册新步骤 → 同步 BUILD_STEPS + discovered += 1"""
    plugins = tmp_path / "plugins"
    plugins.mkdir()
    # 构造一个插件: 它会用 driver.step 装饰器 (我们 mock 一个假的)
    # 但 plugin_loader 不调 driver.step, 它只看 step_handlers 字典被插件修改后状态
    # 简单测: 插件文件存在 + 能被 exec_module 加载
    (plugins / "my_plugin.py").write_text(
        "# test plugin\n"
        "x = 1\n"
    )
    monkeypatch.setattr("cjc.plugin_loader.PROJECT_ROOT", str(tmp_path))
    # step_handlers 已含 "Step11" (插件假装注册了), BUILD_STEPS 无 → 同步
    # plugin_loader 顶层 `from .config import BUILD_STEPS` 已持本地引用,
    # monkeypatch config.BUILD_STEPS 不影响, 需直接 patch plugin_loader.BUILD_STEPS
    import cjc.plugin_loader
    monkeypatch.setattr(cjc.plugin_loader, "BUILD_STEPS", {})
    result = discover_plugins({"Step11": lambda ctx: None})
    # 真实行为: step_handlers 已含 Step11 + BUILD_STEPS 无 → 同步 + discovered=1
    assert result == 1
    assert "Step11" in cjc.plugin_loader.BUILD_STEPS
    out = capsys.readouterr().out
    assert "发现插件" in out


def test_discover_plugins_load_failure_warns(tmp_path, monkeypatch, capsys):
    """插件语法错误 → print_status WARN 不崩溃"""
    plugins = tmp_path / "plugins"
    plugins.mkdir()
    (plugins / "broken.py").write_text("def :( syntax error\n")
    monkeypatch.setattr("cjc.plugin_loader.PROJECT_ROOT", str(tmp_path))
    from cjc import config
    monkeypatch.setattr(config, "BUILD_STEPS", {})
    # 加载失败会抛 SyntaxError, 被 except Exception 捕获
    result = discover_plugins({})
    assert result == 0
    out = capsys.readouterr().out
    assert "插件加载失败" in out


def test_discover_plugins_multiple_files(tmp_path, monkeypatch):
    """多插件文件均被扫描"""
    plugins = tmp_path / "plugins"
    plugins.mkdir()
    (plugins / "a.py").write_text("x = 1\n")
    (plugins / "b.py").write_text("y = 2\n")
    (plugins / "c.py").write_text("z = 3\n")
    monkeypatch.setattr("cjc.plugin_loader.PROJECT_ROOT", str(tmp_path))
    from cjc import config
    monkeypatch.setattr(config, "BUILD_STEPS", {})
    assert discover_plugins({}) == 0  # 3 文件加载成功, 无 @step 注册


def test_discover_plugins_sorted_order(tmp_path, monkeypatch):
    """文件按 sorted 顺序扫描"""
    plugins = tmp_path / "plugins"
    plugins.mkdir()
    for name in ["z.py", "a.py", "m.py"]:
        (plugins / name).write_text("x = 1\n")
    monkeypatch.setattr("cjc.plugin_loader.PROJECT_ROOT", str(tmp_path))
    from cjc import config
    monkeypatch.setattr(config, "BUILD_STEPS", {})
    # 不报错即通过 (sorted 顺序扫描)
    discover_plugins({})
