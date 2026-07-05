"""cjc 测试夹具共享层。

把 ``scripts/`` 加入 ``sys.path``，使 ``import cjc.xxx`` 在源码就地可被测试，
无需安装本包。同时提供 tmp 工作目录与免外网 fixture。
"""
import os
import sys
import importlib

import pytest

# 顶层 conftest 已把 scripts/ 注入 sys.path，此处仅保险重复一次。
_SCRIPTS_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "scripts")
)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)


@pytest.fixture
def reset_cjc_modules():
    """逐用例卸载已 import 的 cjc.* 模块，使模块级常量
    （如 llm_service 的 envvar、parallel 的并行组）按用例 env 重算。"""
    imported = {k: v for k, v in sys.modules.items() if k.startswith("cjc.")}
    for k in list(imported):
        del sys.modules[k]
    yield
    # 用例后清理本用例新 import 的 cjc.*
    for k in list(sys.modules):
        if k.startswith("cjc.") and k not in imported:
            del sys.modules[k]


@pytest.fixture
def tmp_workdir(tmp_path, monkeypatch):
    """chdir 到 tmp_path，便于相对路径 IO 测试。"""
    monkeypatch.chdir(tmp_path)
    return tmp_path
