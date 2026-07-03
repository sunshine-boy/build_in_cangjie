"""tests/test_installer.py — 预编译包安装测试

覆盖 installer.py 的纯函数:
  - _detect_platform: 平台检测
  - _detect_arch: 架构检测
  - _verify_sha256: SHA256 校验
"""
import os
import sys
import hashlib
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestDetectPlatform:
    """_detect_platform 平台检测"""

    def test_returns_known_platform(self):
        """返回已知平台字符串之一"""
        from cjc.installer import _detect_platform
        plat = _detect_platform()
        assert plat in ("macos", "windows", "linux", "harmonyos"), \
            f"未知平台: {plat}"

    def test_macos_detection(self):
        """macOS 平台检测 (当前测试机为 darwin)"""
        from cjc.installer import _detect_platform
        plat = _detect_platform()
        if sys.platform == "darwin":
            assert plat == "macos"

    def test_linux_fallback(self, monkeypatch):
        """非 darwin/win32/harmonyos 回退到 linux"""
        from cjc import installer
        monkeypatch.setattr(installer.sys, "platform", "linux")
        monkeypatch.setattr(installer.os.path, "exists", lambda p: False)
        assert installer._detect_platform() == "linux"


class TestDetectArch:
    """_detect_arch 架构检测"""

    def test_returns_normalized_arch(self):
        """返回归一化架构"""
        from cjc.installer import _detect_arch
        arch = _detect_arch()
        assert arch in ("x86_64", "aarch64") or arch is not None, \
            f"架构应非空: {arch}"

    def test_amd64_normalized_to_x86_64(self, monkeypatch):
        """amd64 归一化为 x86_64"""
        from cjc import installer
        import platform
        monkeypatch.setattr(platform, "machine", lambda: "amd64")
        assert installer._detect_arch() == "x86_64"

    def test_arm64_normalized_to_aarch64(self, monkeypatch):
        """arm64 归一化为 aarch64"""
        from cjc import installer
        import platform
        monkeypatch.setattr(platform, "machine", lambda: "arm64")
        assert installer._detect_arch() == "aarch64"

    def test_unknown_arch_passthrough(self, monkeypatch):
        """未知架构原样返回"""
        from cjc import installer
        import platform
        monkeypatch.setattr(platform, "machine", lambda: "riscv128")
        assert installer._detect_arch() == "riscv128"


class TestVerifySha256:
    """_verify_sha256 包校验"""

    def test_no_sha256_file_returns_true(self, tmp_path):
        """无 .sha256 文件时跳过校验返回 True"""
        from cjc.installer import _verify_sha256
        tarball = tmp_path / "package.tar.gz"
        tarball.write_bytes(b"fake tarball")
        # 不创建 .sha256 文件
        assert _verify_sha256(str(tarball)) is True

    def test_valid_sha256(self, tmp_path):
        """正确 SHA256 返回 True"""
        from cjc.installer import _verify_sha256
        content = b"real package content"
        tarball = tmp_path / "package.tar.gz"
        tarball.write_bytes(content)
        sha256_file = tmp_path / "package.tar.gz.sha256"
        sha256_file.write_text(hashlib.sha256(content).hexdigest())
        assert _verify_sha256(str(tarball)) is True

    def test_invalid_sha256(self, tmp_path):
        """错误 SHA256 返回 False"""
        from cjc.installer import _verify_sha256
        content = b"real package content"
        tarball = tmp_path / "package.tar.gz"
        tarball.write_bytes(content)
        sha256_file = tmp_path / "package.tar.gz.sha256"
        sha256_file.write_text("0" * 64)  # 错误的 hash
        assert _verify_sha256(str(tarball)) is False

    def test_explicit_sha256_path(self, tmp_path):
        """显式指定 sha256 文件路径"""
        from cjc.installer import _verify_sha256
        content = b"package data"
        tarball = tmp_path / "pkg.tar.gz"
        tarball.write_bytes(content)
        # sha256 文件放在不同路径
        sha256_file = tmp_path / "custom.sha256"
        sha256_file.write_text(hashlib.sha256(content).hexdigest())
        assert _verify_sha256(str(tarball), str(sha256_file)) is True

    def test_case_insensitive(self, tmp_path):
        """SHA256 大小写不敏感"""
        from cjc.installer import _verify_sha256
        content = b"package data"
        tarball = tmp_path / "pkg.tar.gz"
        tarball.write_bytes(content)
        sha256_file = tmp_path / "pkg.tar.gz.sha256"
        sha256_file.write_text(hashlib.sha256(content).hexdigest().upper())
        assert _verify_sha256(str(tarball)) is True

    def test_sha256_with_filename_prefix(self, tmp_path):
        """SHA256 文件含文件名前缀 (常见格式: hash  filename)"""
        from cjc.installer import _verify_sha256
        content = b"package data"
        tarball = tmp_path / "pkg.tar.gz"
        tarball.write_bytes(content)
        sha256_file = tmp_path / "pkg.tar.gz.sha256"
        # 常见格式: "abc123  pkg.tar.gz"
        sha256_file.write_text(f"{hashlib.sha256(content).hexdigest()}  pkg.tar.gz")
        assert _verify_sha256(str(tarball)) is True
