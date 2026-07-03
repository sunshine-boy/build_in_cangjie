"""tests/test_package.py — 打包模块测试"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestPackageBuilder:
    """打包构建器测试"""
    
    def test_detect_platform(self):
        """平台检测返回有效值"""
        from cjc.package_builder import _detect_platform_arch
        os_name, arch = _detect_platform_arch()
        assert os_name in ("macos", "linux", "windows", "harmonyos")
        assert arch in ("x86_64", "aarch64")
    
    def test_generate_package_name(self):
        """包名生成正确"""
        from cjc.package_builder import _generate_package_name
        name = _generate_package_name("example/hello", "1.0.0", "macos", "aarch64")
        assert name == "example_hello-1.0.0-macos-aarch64.tar.gz"
    
    def test_format_size(self):
        """文件大小格式化"""
        from cjc.package_builder import _format_size
        assert _format_size(500) == "500.0 B"
        assert _format_size(1500) == "1.5 KB"
        assert _format_size(1500000) == "1.4 MB"
    
    def test_compute_sha256(self, tmp_path):
        """SHA256计算"""
        from cjc.package_builder import _compute_sha256
        f = tmp_path / "test.bin"
        f.write_bytes(b"hello world" * 100)
        sha = _compute_sha256(str(f))
        assert len(sha) == 64
    
    def test_collect_artifacts_empty(self, tmp_path):
        """无产物时返回空"""
        from cjc.package_builder import _collect_artifacts
        artifacts, base = _collect_artifacts(str(tmp_path))
        assert artifacts == []
    
    def test_collect_artifacts_with_files(self, tmp_path):
        """有产物时正确收集"""
        from cjc.package_builder import _collect_artifacts
        release = tmp_path / "target" / "release"
        release.mkdir(parents=True)
        (release / "app.o").write_text("obj")
        (release / "lib.so").write_text("lib")
        
        artifacts, base = _collect_artifacts(str(tmp_path))
        assert len(artifacts) > 0
        assert str(release) in base
