"""tests/test_registry.py — 项目注册中心单测

覆盖 registry.py:
  - _resolve_project_path: 项目ID → 归档路径解析
  - _replace_placeholders: 模板占位符替换
  - _create_default_readme / _create_default_notes: 默认文件生成
  - cmd_init / cmd_status / _scaffold_from_template: 通过临时目录验证
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestResolveProjectPath:
    """_resolve_project_path 项目ID → 路径"""

    def test_simple_project_id(self):
        from cjc.registry import _resolve_project_path
        path = _resolve_project_path("my-app")
        assert path.endswith(os.path.join("archives", "my-app"))

    def test_namespaced_project_id(self):
        from cjc.registry import _resolve_project_path
        path = _resolve_project_path("example/http-server")
        assert path.endswith(os.path.join("archives", "example", "http-server"))

    def test_deep_namespace(self):
        from cjc.registry import _resolve_project_path
        path = _resolve_project_path("org/team/project")
        # 只拆第一个 /, 其余作为 name
        assert "archives" in path
        assert "org" in path


class TestReplacePlaceholders:
    """_replace_placeholders 模板占位符替换"""

    def test_replaces_mylib4cj(self, tmp_path):
        from cjc.registry import _replace_placeholders
        tpl = tmp_path / "tpl.txt"
        tpl.write_text("name: mylib4cj\ncli: mycli\n")
        _replace_placeholders(str(tpl), "foo")
        content = tpl.read_text()
        assert "mylib4cj" not in content
        assert "foo4cj" in content
        assert "mycli" not in content
        assert "foo" in content

    def test_preserves_unrelated_content(self, tmp_path):
        from cjc.registry import _replace_placeholders
        tpl = tmp_path / "tpl.txt"
        original = "some unrelated content\nwith mylib4cj mention\n"
        tpl.write_text(original)
        _replace_placeholders(str(tpl), "bar")
        # 非 mylib4cj/mycli 内容保留
        content = tpl.read_text()
        assert "some unrelated content" in content


class TestTemplatePlaceholderIsolation:
    """P2-b: 各模板自带 placeholders 字段, 占位符表隔离防误伤"""

    def test_template_map_has_placeholders(self):
        """3 模板都自带 placeholders 字段"""
        from cjc.registry import _TEMPLATE_MAP
        for name, info in _TEMPLATE_MAP.items():
            assert "placeholders" in info, f"{name} 模板应有 placeholders"
            assert isinstance(info["placeholders"], dict)

    def test_lib_template_only_lib_placeholders(self):
        """lib 模板仅含 mylib4cj + 库描述, 不含 cli/ffi"""
        from cjc.registry import _TEMPLATE_MAP
        lib_p = _TEMPLATE_MAP["lib"]["placeholders"]
        assert "mylib4cj" in lib_p
        assert "mycli" not in lib_p, "lib 模板不应含 cli 占位符"
        assert "myffi4cj" not in lib_p, "lib 模板不应含 ffi 占位符"

    def test_cli_template_only_cli_placeholders(self):
        from cjc.registry import _TEMPLATE_MAP
        cli_p = _TEMPLATE_MAP["cli"]["placeholders"]
        assert "mycli" in cli_p
        assert "mylib4cj" not in cli_p

    def test_ffi_template_only_ffi_placeholders(self):
        from cjc.registry import _TEMPLATE_MAP
        ffi_p = _TEMPLATE_MAP["ffi"]["placeholders"]
        assert "myffi4cj" in ffi_p
        assert "mycli" not in ffi_p

    def test_custom_placeholders_isolate(self, tmp_path):
        """传入 placeholders= 只替换表内占位符, 不误伤表外"""
        from cjc.registry import _replace_placeholders
        tpl = tmp_path / "tpl.txt"
        tpl.write_text("lib: mylib4cj\ncli: mycli\nffi: myffi4cj\n")
        # 仅传 lib 占位符表 — mycli/myffi4cj 应保留不动
        _replace_placeholders(str(tpl), "foo",
                              placeholders={"mylib4cj": "{project_name}4cj"})
        content = tpl.read_text()
        assert "foo4cj" in content, "mylib4cj 应被替换"
        assert "mycli" in content, "mycli 不应被 lib 模板误伤"
        assert "myffi4cj" in content, "myffi4cj 不应被 lib 模板误伤"

    def test_default_placeholders_compat(self, tmp_path):
        """缺省 placeholders 用 _DEFAULT_PLACEHOLDERS (兼容旧 2 参数)"""
        from cjc.registry import _replace_placeholders
        tpl = tmp_path / "tpl.txt"
        tpl.write_text("mylib4cj\nmycli\nmyffi4cj\n")
        _replace_placeholders(str(tpl), "ut")
        content = tpl.read_text()
        assert "ut4cj" in content
        assert "ut" in content


class TestCreateDefaultReadme:
    """_create_default_readme (project_id, version, version_path)"""

    def test_creates_readme_with_project_name(self, tmp_path):
        from cjc.registry import _create_default_readme
        _create_default_readme("myproject", "1.0.0", str(tmp_path))
        readme = tmp_path / "README.md"
        assert readme.exists()
        content = readme.read_text()
        assert "myproject" in content
        assert "1.0.0" in content

    def test_does_not_overwrite_existing(self, tmp_path):
        """已存在 README 不覆盖"""
        from cjc.registry import _create_default_readme
        existing = tmp_path / "README.md"
        existing.write_text("original content")
        _create_default_readme("proj", "1.0", str(tmp_path))
        assert existing.read_text() == "original content"


class TestCreateDefaultNotes:
    """_create_default_notes (project_id, version, version_path)"""

    def test_creates_notes_file(self, tmp_path):
        from cjc.registry import _create_default_notes
        _create_default_notes("myproject", "1.0.0", str(tmp_path))
        notes = tmp_path / "notes.md"
        assert notes.exists()
        content = notes.read_text()
        assert "myproject" in content
        assert "适配笔记" in content

    def test_does_not_overwrite_existing(self, tmp_path):
        from cjc.registry import _create_default_notes
        existing = tmp_path / "notes.md"
        existing.write_text("original")
        _create_default_notes("p", "v", str(tmp_path))
        assert existing.read_text() == "original"


class TestCmdStatus:
    """cmd_status 项目状态查询"""

    def test_status_nonexistent_project(self, capsys, monkeypatch):
        """未注册项目不崩溃"""
        from cjc.registry import cmd_status
        from cjc.config import ARCHIVES_DIR
        monkeypatch.setattr("cjc.registry.ARCHIVES_DIR", "/nonexistent/xyz")
        # 不应抛异常
        try:
            cmd_status(["nonexistent-project-xyz"])
        except SystemExit:
            pass  # 可能 sys.exit
        except Exception as e:
            pytest.fail(f"cmd_status 崩溃: {e}")

    def test_status_no_args(self, capsys):
        """无参数不崩溃"""
        from cjc.registry import cmd_status
        try:
            cmd_status([])
        except SystemExit:
            pass
        except Exception as e:
            pytest.fail(f"cmd_status([]) 崩溃: {e}")
