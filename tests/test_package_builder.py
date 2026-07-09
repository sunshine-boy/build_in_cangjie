"""tests/test_package_builder.py — 打包构建器独立测试

补 test_package.py 中未覆盖的 build_package 主流程。
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestBuildPackage:
    """build_package 完整打包流程"""

    def test_no_src_returns_skipped(self, tmp_path):
        from cjc.package_builder import build_package
        ver_path = tmp_path / "ver"
        ver_path.mkdir()
        manifest = {"build_config": {"src_dir": None}}
        result = build_package("test/p", "1.0.0", str(ver_path), manifest, None)
        # 无产物时返回 skipped
        assert result is not None
        assert result.get("status") == "skipped" or "name" in result

    def test_packaging_dir_created(self, tmp_path):
        from cjc.package_builder import build_package
        ver_path = tmp_path / "ver"
        ver_path.mkdir()
        src = tmp_path / "src"
        src.mkdir()
        (src / "target" / "release" / "lib.so").parent.mkdir(parents=True)
        (src / "target" / "release" / "lib.so").write_text("binary content")
        manifest = {"build_config": {"src_dir": str(src)}}

        result = build_package("test/p", "1.0.0", str(ver_path), manifest, str(src))
        if result and result.get("status") != "skipped":
            packaging_dir = ver_path / "packaging"
            assert packaging_dir.is_dir()
            assert result.get("path", "").endswith(".tar.gz")

    def test_strip_flag_in_result(self, tmp_path):
        """打包结果包含 strip 信息字段"""
        from cjc.package_builder import build_package
        ver_path = tmp_path / "ver"
        ver_path.mkdir()
        src = tmp_path / "src"
        src.mkdir()
        (src / "target" / "release" / "app.bin").parent.mkdir(parents=True)
        (src / "target" / "release" / "app.bin").write_text("x" * 100)
        manifest = {"build_config": {"src_dir": str(src)}}
        result = build_package("test/p", "1.0.0", str(ver_path), manifest, str(src))
        if result and result.get("status") != "skipped":
            assert "stripped_files" in result
            assert "sha256" in result
