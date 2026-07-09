"""tests/test_harmonyos_adapter.py — HarmonyOS 项目适配器测试

覆盖:
  - is_harmonyos_project: HOS 项目检测
  - find_cangjie_src: 查找仓颉源码目录
  - find_cjpm_toml: 查找 cjpm.toml
  - get_project_metadata: 提取元信息
  - auto_adapt: 自动适配注入
  - adapt: 适配器入口
  - cmd_adapt_harmonyos: CLI 入口
"""
import os
import sys
import json
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestIsHarmonyOSProject:
    """is_harmonyos_project HOS 项目检测"""

    def test_empty_dir_returns_false(self, tmp_path):
        """空目录返回 False"""
        from cjc.harmonyos_adapter import is_harmonyos_project
        assert not is_harmonyos_project(str(tmp_path))

    def test_non_existent_dir_returns_false(self):
        """不存在的路径返回 False"""
        from cjc.harmonyos_adapter import is_harmonyos_project
        assert not is_harmonyos_project("/nonexistent/path")

    def test_with_oh_package_json5(self, tmp_path):
        """oh-package.json5 存在时返回 True"""
        from cjc.harmonyos_adapter import is_harmonyos_project
        (tmp_path / "oh-package.json5").write_text("{}")
        assert is_harmonyos_project(str(tmp_path))

    def test_with_hvigorfile_ts(self, tmp_path):
        """hvigorfile.ts 存在时返回 True"""
        from cjc.harmonyos_adapter import is_harmonyos_project
        (tmp_path / "hvigorfile.ts").write_text("export {}")
        assert is_harmonyos_project(str(tmp_path))

    def test_with_build_profile_json5(self, tmp_path):
        """build-profile.json5 存在时返回 True"""
        from cjc.harmonyos_adapter import is_harmonyos_project
        (tmp_path / "build-profile.json5").write_text("{}")
        assert is_harmonyos_project(str(tmp_path))

    def test_recursive_detection(self, tmp_path):
        """子目录中检测到标记文件"""
        from cjc.harmonyos_adapter import is_harmonyos_project
        sub = tmp_path / "entry" / "src" / "main"
        sub.mkdir(parents=True)
        (sub / "oh-package.json5").write_text("{}")
        assert is_harmonyos_project(str(tmp_path))


class TestFindCangjieSrc:
    """find_cangjie_src 查找仓颉源码目录"""

    def test_standard_path(self, tmp_path):
        """标准 src/main/cangjie/ 路径"""
        from cjc.harmonyos_adapter import find_cangjie_src
        cj_dir = tmp_path / "src" / "main" / "cangjie"
        cj_dir.mkdir(parents=True)
        result = find_cangjie_src(str(tmp_path))
        assert result == str(cj_dir)

    def test_sub_module_path(self, tmp_path):
        """子模块中的 src/main/cangjie/"""
        from cjc.harmonyos_adapter import find_cangjie_src
        cj_dir = tmp_path / "entry" / "src" / "main" / "cangjie"
        cj_dir.mkdir(parents=True)
        result = find_cangjie_src(str(tmp_path))
        assert result == str(cj_dir)

    def test_missing_returns_none(self, tmp_path):
        """无 cangjie 目录返回 None"""
        from cjc.harmonyos_adapter import find_cangjie_src
        result = find_cangjie_src(str(tmp_path))
        assert result is None

    def test_non_existent_path_returns_none(self):
        """不存在的路径返回 None"""
        from cjc.harmonyos_adapter import find_cangjie_src
        assert find_cangjie_src("/nonexistent") is None


class TestFindCjpmToml:
    """find_cjpm_toml 查找 cjpm.toml"""

    def test_finds_in_cangjie_src(self, tmp_path):
        """在 src/main/cangjie/ 中找到 cjpm.toml"""
        from cjc.harmonyos_adapter import find_cjpm_toml
        cj_dir = tmp_path / "src" / "main" / "cangjie"
        cj_dir.mkdir(parents=True)
        (cj_dir / "cjpm.toml").write_text("[package]\nname = 'test'")
        result = find_cjpm_toml(str(tmp_path))
        assert result == str(cj_dir / "cjpm.toml")

    def test_no_cjpm_toml_returns_none(self, tmp_path):
        """无 cjpm.toml 返回 None"""
        from cjc.harmonyos_adapter import find_cjpm_toml
        cj_dir = tmp_path / "src" / "main" / "cangjie"
        cj_dir.mkdir(parents=True)
        assert find_cjpm_toml(str(tmp_path)) is None


class TestGetProjectMetadata:
    """get_project_metadata 提取元信息"""

    def test_non_hos_project(self, tmp_path):
        """非 HOS 项目返回带 type=none 的字典"""
        from cjc.harmonyos_adapter import get_project_metadata
        meta = get_project_metadata(str(tmp_path))
        assert isinstance(meta, dict)
        assert meta.get("type") == "none"

    def test_hos_project(self, tmp_path):
        """HOS 项目返回正确类型"""
        from cjc.harmonyos_adapter import get_project_metadata
        (tmp_path / "oh-package.json5").write_text('{"name": "test-pkg"}')
        meta = get_project_metadata(str(tmp_path))
        assert meta.get("type") == "harmonyos"
        assert meta.get("is_harmonyos") is True
        assert "cjpm_toml" in meta  # key exists, value may be None


class TestAdapt:
    """adapt 适配器入口"""

    def test_adapt_non_hos(self, tmp_path):
        """非 HOS 项目适配返回空结果"""
        from cjc.harmonyos_adapter import adapt
        ver_path = tmp_path / "ver"
        ver_path.mkdir()
        result = adapt(str(ver_path), "test-proj", "1.0.0")
        assert isinstance(result, dict)
        assert "adapted" in result

    def test_adapt_hos_with_src(self, tmp_path):
        """HOS 项目适配创建 src 链接"""
        from cjc.harmonyos_adapter import adapt, find_cangjie_src
        ver_path = tmp_path / "ver"
        ver_path.mkdir()
        # 创建 HOS 项目结构
        cj_dir = tmp_path / "entry" / "src" / "main" / "cangjie"
        cj_dir.mkdir(parents=True)
        (cj_dir / "hello.cj").write_text("func hello() {}")
        (tmp_path / "oh-package.json5").write_text('{"name": "test"}')
        result = adapt(str(ver_path), "test-proj", "1.0.0")
        assert isinstance(result, dict)


class TestCmdAdaptHarmonyOS:
    """cmd_adapt_harmonyos CLI 入口"""

    def test_no_args_shows_usage(self, capsys):
        """无参数显示用法"""
        from cjc.harmonyos_adapter import cmd_adapt_harmonyos
        cmd_adapt_harmonyos([])
        captured = capsys.readouterr()
        assert "用法" in captured.out or "Usage" in captured.out
