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

    def test_build_package_full_flow(self, tmp_path):
        """build_package 主流程：构造 target/release 产物跑完整打包

        回归 P0-1: pkg_info 必须在 _generate_sbom 调用前赋值，
        否则走到 SBOM 生成路径会抛 NameError。
        """
        import json
        from cjc.package_builder import build_package

        # 构造构建产物目录（build_dir/target/release/<binary>）
        build_dir = tmp_path / "src"
        release = build_dir / "target" / "release"
        release.mkdir(parents=True)
        binary = release / "hello"
        binary.write_bytes(b"\x7fELF" + b"\x00" * 256)  # 模拟可执行文件

        # ver_path 作为打包输出根（packaging/ 与 manifest.yaml 写入此处）
        ver_path = tmp_path / "versions" / "1.0.0"
        ver_path.mkdir(parents=True)

        manifest = {
            "cangjie_version": "1.0.5",
            "author": "tester",
            "license": "MIT",
            "build_config": {
                "cjc_version": "12.0",
                "src_dir": str(build_dir),
                "dependencies": {"libc": "1.0"},
            },
        }

        result = build_package("example/hello", "1.0.0", str(ver_path),
                               manifest, str(build_dir))

        # 主流程应成功返回 pkg_info 而非 None/skipped
        assert result is not None
        assert result.get("status") != "skipped"
        assert result["name"].endswith(".tar.gz")
        assert result["sha256"] and len(result["sha256"]) == 64
        assert result["artifacts"] >= 1

        # tar.gz 产物落盘
        pkg_path = result["path"]
        assert os.path.exists(pkg_path)
        assert os.path.exists(pkg_path + ".sha256")

        # SBOM 文件落盘且为合法 CycloneDX JSON
        sbom_file = pkg_path.replace(".tar.gz", ".sbom.json")
        assert os.path.exists(sbom_file)
        with open(sbom_file, "r", encoding="utf-8") as f:
            sbom = json.load(f)
        assert sbom["bomFormat"] == "CycloneDX"
        assert sbom["specVersion"] == "1.4"
        assert sbom["metadata"]["component"]["sha256"] == result["sha256"]

        # manifest 已写回 package 字段
        from cjc.io_helpers import load_yaml
        manifestReloaded = load_yaml(os.path.join(str(ver_path), "manifest.yaml"))
        assert manifestReloaded["build_config"]["package"]["name"] == result["name"]
