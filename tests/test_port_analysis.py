"""tests/test_port_analysis.py — TPC 移植分析测试

覆盖: list_ports (纯函数)
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestListPorts:
    """list_ports 移植项目列表"""

    def test_returns_list(self):
        from cjc.port_analysis import list_ports
        ports = list_ports()
        assert isinstance(ports, list)
