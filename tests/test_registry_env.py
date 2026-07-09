"""tests/test_registry_env.py — init --check-env 环境检查测试 (P2-16)

覆盖:
  - _check_environment: 依赖工具检查
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestCheckEnvironment:
    """_check_environment 依赖检查"""

    def test_returns_list(self):
        """返回结果应为列表"""
        from cjc.registry import _check_environment
        result = _check_environment()
        assert isinstance(result, list)

    def test_python_detected(self):
        """Python 应被检测到"""
        from cjc.registry import _check_environment
        missing = _check_environment()
        assert "Python" not in " ".join(missing), "Python 应可用"
