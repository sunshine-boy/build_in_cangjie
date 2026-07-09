"""tests/test_live_server_service.py — live_server 服务管理测试 (P2-14)

覆盖:
  - _detect_init_system: 检测初始化系统
  - _get_service_path: 获取服务文件路径
"""
import os
import sys
import platform
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestDetectInitSystem:
    """_detect_init_system 检测"""

    def test_returns_known_system(self):
        from cjc.live_server_service import _detect_init_system
        system = _detect_init_system()
        assert system in ("systemd", "launchd", "sysvinit", "unknown")

    def test_darwin_returns_launchd(self, monkeypatch):
        from cjc.live_server_service import _detect_init_system
        monkeypatch.setattr(platform, "system", lambda: "Darwin")
        assert _detect_init_system() == "launchd"


class TestGetServicePath:
    """_get_service_path 路径生成"""

    def test_launchd_path(self):
        from cjc.live_server_service import _get_service_path
        path = _get_service_path("launchd")
        if path:
            assert "LaunchAgents" in path
            assert "plist" in path

    def test_unknown_returns_none(self):
        from cjc.live_server_service import _get_service_path
        assert _get_service_path("unknown") is None


class TestEnsureServeCmdEnhanced:
    """ensure_serve_cmd_enhanced CLI"""

    def test_no_args(self, capsys):
        from cjc.live_server_service import ensure_serve_cmd_enhanced
        ensure_serve_cmd_enhanced([])
        captured = capsys.readouterr()
        assert "用法" in captured.out or "--install" in captured.out
