"""tests/test_platform.py — 平台检测模块 mock 测试

全量 mock platform.system/machine/release，
不依赖真实操作系统环境。
"""
import os
import sys
import pytest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestDetectPlatform:
    """detect_platform 平台检测 (全 mock)"""

    def _mock_detect(self, system_name, machine_name, release="",
                     cangjie_ok=True, cangjie_stdout="cjc 1.0.5",
                     path_exists_result=None):
        """辅助: mock sys_platform + run_cmd + os.path.exists"""
        patchers = [
            patch("cjc.platform.sys_platform.system", return_value=system_name),
            patch("cjc.platform.sys_platform.machine", return_value=machine_name),
            patch("cjc.platform.sys_platform.release", return_value=release),
            patch("cjc.platform.run_cmd", return_value={
                "success": cangjie_ok,
                "stdout": cangjie_stdout,
                "stderr": "",
            }),
        ]
        # 如果需要 mock os.path.exists
        if path_exists_result is not None:
            def _mock_exists(path):
                if path == "/system/lib64/libcangjie_runtime.z.so":
                    return path_exists_result
                return os.path.exists(path)
            patchers.append(patch("cjc.platform.os.path.exists", side_effect=_mock_exists))

        for p in patchers:
            p.start()
        from cjc.platform import detect_platform
        result = detect_platform()
        for p in patchers:
            p.stop()
        return result

    def test_macos_arm64(self):
        """macOS arm64 → macos + aarch64"""
        r = self._mock_detect("Darwin", "arm64")
        assert r["name"] == "macos"
        assert r["arch"] == "aarch64"
        assert r["system"] == "darwin"

    def test_macos_x86_64(self):
        """macOS x86_64 → macos + x86_64"""
        r = self._mock_detect("Darwin", "x86_64")
        assert r["name"] == "macos"
        assert r["arch"] == "x86_64"

    def test_linux_x86_64(self):
        """Linux x86_64 → linux + x86_64"""
        r = self._mock_detect("Linux", "x86_64")
        assert r["name"] == "linux"
        assert r["arch"] == "x86_64"

    def test_linux_aarch64(self):
        """Linux aarch64 → linux + aarch64"""
        r = self._mock_detect("Linux", "aarch64")
        assert r["name"] == "linux"
        assert r["arch"] == "aarch64"

    def test_harmonyos(self):
        """Linux + libcangjie_runtime → harmonyos"""
        r = self._mock_detect("Linux", "aarch64",
                              path_exists_result=True)
        assert r["name"] == "harmonyos"
        assert r["is_harmonyos"] is True
        assert r["arch"] == "aarch64"

    def test_harmonyos_via_release(self):
        """Linux + ohos in release → harmonyos (无 runtime 时靠 release 检测)"""
        r = self._mock_detect("Linux", "aarch64",
                              release="5.10.0-ohos-xxx",
                              path_exists_result=False)
        assert r["name"] == "harmonyos"
        assert r["is_harmonyos"] is True

    def test_windows_amd64(self):
        """Windows amd64 → windows + amd64"""
        r = self._mock_detect("Windows", "amd64")
        assert r["name"] == "windows"
        assert r["arch"] == "amd64"

    def test_windows_x86_64(self):
        """Windows x86_64 → windows + amd64 (x86_64 映射为 amd64)"""
        r = self._mock_detect("Windows", "x86_64")
        assert r["name"] == "windows"
        assert r["arch"] == "amd64"

    def test_unknown_system(self):
        """未知系统名直传"""
        r = self._mock_detect("FreeBSD", "x86_64")
        assert r["name"] == "freebsd"
        assert r["arch"] == "x86_64"

    def test_cangjie_version_detected(self):
        """cjc --version 成功时读取版本号"""
        r = self._mock_detect("Linux", "x86_64",
                              cangjie_ok=True,
                              cangjie_stdout="Cangjie Compiler 1.0.5 LTS")
        assert r["cangjie_version"] == "LTS"

    def test_cangjie_version_unknown(self):
        """cjc --version 失败时版本为 unknown"""
        r = self._mock_detect("Linux", "x86_64",
                              cangjie_ok=False)
        assert r["cangjie_version"] == "unknown"

    def test_is_wsl(self):
        """Linux + microsoft in release → is_wsl=True"""
        r = self._mock_detect("Linux", "x86_64",
                              release="5.10.102.2-microsoft-standard-WSL2")
        assert r["is_wsl"] is True

    def test_is_not_wsl(self):
        """Linux + 无 microsoft → is_wsl=False"""
        r = self._mock_detect("Linux", "x86_64", release="5.10.0-generic")
        assert r["is_wsl"] is False

    def test_python_version_included(self):
        """返回包含 python_version 字段"""
        r = self._mock_detect("Linux", "x86_64")
        assert "python_version" in r
        assert len(r["python_version"]) > 0

    def test_harmonyos_without_runtime(self):
        """无 runtime + 无 ohos release → linux（非 harmonyos）"""
        r = self._mock_detect("Linux", "x86_64",
                              release="5.10.0-generic",
                              path_exists_result=False)
        assert r["name"] == "linux"
        assert r["is_harmonyos"] is False
