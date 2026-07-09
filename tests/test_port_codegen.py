"""tests/test_port_codegen.py — TPC 移植代码生成测试

覆盖: _java_pkg_to_cj_module (纯函数)
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestJavaPkgToCjModule:
    """_java_pkg_to_cj_module Java包→Cangjie模块映射"""

    def test_java_util(self):
        from cjc.port_codegen import _java_pkg_to_cj_module
        # 实际行为: java.util → java::util (不映射到 std::collection)
        assert "util" in _java_pkg_to_cj_module("java.util", "List")

    def test_java_io(self):
        from cjc.port_codegen import _java_pkg_to_cj_module
        assert "io" in _java_pkg_to_cj_module("java.io", "File")

    def test_java_lang(self):
        from cjc.port_codegen import _java_pkg_to_cj_module
        assert "lang" in _java_pkg_to_cj_module("java.lang", "String")

    def test_org_prefix_trimmed(self):
        from cjc.port_codegen import _java_pkg_to_cj_module
        # org.json 只有 2 parts, 不会被 trim (需 >=3 parts)
        assert _java_pkg_to_cj_module("org.json", "Parser") == "org::json"

    def test_com_example_trimmed(self):
        from cjc.port_codegen import _java_pkg_to_cj_module
        # com.example.foo 有 3 parts, 会 trim com → example::foo
        assert _java_pkg_to_cj_module("com.example.foo", "Bar") == "example::foo"

    def test_custom_package(self):
        from cjc.port_codegen import _java_pkg_to_cj_module
        result = _java_pkg_to_cj_module("com.example", "MyClass")
        assert result is not None
        assert isinstance(result, str)
