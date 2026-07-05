"""tests/test_port.py — D2 移植自动化测试

覆盖 port.py 的纯转换函数 (无 IO 依赖):
  - _java_pkg_to_cj_module: Java 包名 → Cangjie 模块名
  - _java_import_to_cj: Java import → Cangjie use 映射
  - _java_type_to_cj: Java 类型 → Cangjie 类型
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.port import _java_pkg_to_cj_module, _java_import_to_cj, _java_type_to_cj


# ─── _java_pkg_to_cj_module ───────────────────────────────────

class TestJavaPkgToCjModule:
    def test_com_prefix_stripped(self):
        """com.example.foo → example::foo (剥前缀)"""
        assert _java_pkg_to_cj_module("com.example.foo", "default") == "example::foo"

    def test_org_prefix_stripped(self):
        assert _java_pkg_to_cj_module("org.apache.utils", "default") == "apache::utils"

    def test_net_prefix_stripped(self):
        assert _java_pkg_to_cj_module("net.example.lib", "default") == "example::lib"

    def test_io_prefix_stripped(self):
        assert _java_pkg_to_cj_module("io.example.lib", "default") == "example::lib"

    def test_app_prefix_stripped(self):
        assert _java_pkg_to_cj_module("app.example.lib", "default") == "example::lib"

    def test_empty_package_uses_default(self):
        """空包名 → default.lower()"""
        assert _java_pkg_to_cj_module("", "MyLib") == "mylib"

    def test_no_known_prefix(self):
        """无识别前缀 → 直接 :: 拼接"""
        assert _java_pkg_to_cj_module("foo.bar.baz", "default") == "foo::bar::baz"

    def test_single_part_no_prefix(self):
        assert _java_pkg_to_cj_module("foo", "default") == "foo"


# ─── _java_import_to_cj ───────────────────────────────────────

class TestJavaImportToCj:
    def test_java_util_maps_to_std_collection(self):
        assert _java_import_to_cj("java.util.List") == "std::collection"

    def test_java_io_maps_to_std_io(self):
        assert _java_import_to_cj("java.io.File") == "std::io"

    def test_java_lang_maps_to_std(self):
        assert _java_import_to_cj("java.lang.String") == "std"

    def test_java_time_maps_to_std_time(self):
        assert _java_import_to_cj("java.time.LocalDateTime") == "std::time"

    def test_org_json_maps_to_thirdparty(self):
        assert _java_import_to_cj("org.json.JSONObject") == "thirdparty::json"

    def test_com_example_stripped(self):
        """项目内引用 com.example.foo.Bar → example::foo::Bar"""
        assert _java_import_to_cj("com.example.foo.Bar") == "example::foo::Bar"

    def test_no_match_dot_to_colon(self):
        """无映射时 . → ::"""
        assert _java_import_to_cj("foo.bar.Baz") == "foo::bar::Baz"


# ─── _java_type_to_cj ─────────────────────────────────────────

class TestJavaTypeToCj:
    def test_string(self):
        assert _java_type_to_cj("String") == "String"

    def test_int_to_int64(self):
        assert _java_type_to_cj("int") == "Int64"

    def test_long_to_int64(self):
        assert _java_type_to_cj("long") == "Int64"

    def test_double_to_float64(self):
        assert _java_type_to_cj("double") == "Float64"

    def test_float_to_float32(self):
        assert _java_type_to_cj("float") == "Float32"

    def test_boolean_to_bool(self):
        assert _java_type_to_cj("boolean") == "Bool"

    def test_void(self):
        assert _java_type_to_cj("void") == "Void"

    def test_byte_to_int8(self):
        assert _java_type_to_cj("byte") == "Int8"

    def test_short_to_int16(self):
        assert _java_type_to_cj("short") == "Int16"

    def test_char_to_rune(self):
        assert _java_type_to_cj("char") == "Rune"

    def test_object_to_any(self):
        assert _java_type_to_cj("Object") == "Any"

    def test_list_to_array(self):
        assert _java_type_to_cj("List") == "Array"

    def test_map_to_hashmap(self):
        assert _java_type_to_cj("Map") == "HashMap"

    def test_set_to_hashset(self):
        assert _java_type_to_cj("Set") == "HashSet"

    def test_optional_to_option(self):
        assert _java_type_to_cj("Optional") == "Option"

    def test_generic_stripped(self):
        """泛型参数被剥: List<String> → Array"""
        assert _java_type_to_cj("List<String>") == "Array"

    def test_map_generic_stripped(self):
        assert _java_type_to_cj("Map<String, Integer>") == "HashMap"

    def test_unknown_type_passthrough(self):
        """未知类型原样返回 (剥泛型后)"""
        assert _java_type_to_cj("MyCustomType") == "MyCustomType"

    def test_unknown_generic_passthrough(self):
        assert _java_type_to_cj("Foo<Bar>") == "Foo"
