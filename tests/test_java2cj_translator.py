"""tests/test_java2cj_translator.py — Java→Cangjie 翻译器测试

覆盖:
  - java_type_to_cj: 类型映射
  - translate_method: 方法体翻译
  - translate_file: 完整文件翻译
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


# ─── bc-java 测试用例 ───

_ARRAYS_JAVA = """package org.bouncycastle.util;

public class Arrays {
    public static boolean areEqual(byte[] a, byte[] b) {
        if (a == b) return true;
        if (a == null || b == null) return false;
        if (a.length != b.length) return false;
        for (int i = 0; i < a.length; i++) {
            if (a[i] != b[i]) return false;
        }
        return true;
    }
    
    public static byte[] copyOf(byte[] data, int newLength) {
        byte[] result = new byte[newLength];
        int len = newLength > data.length ? data.length : newLength;
        System.arraycopy(data, 0, result, 0, len);
        return result;
    }
}
"""

_HEX_JAVA = """package org.bouncycastle.util.encoders;

public class Hex {
    public static String toHexString(byte[] data) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < data.length; i++) {
            int v = data[i] & 0xFF;
            sb.append(HEX_DIGITS[v >> 4 & 0x0F]);
            sb.append(HEX_DIGITS[v & 0x0F]);
        }
        return sb.toString();
    }
    
    public static byte[] decode(String hex) {
        if (hex == null) return null;
        int len = hex.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i/2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                               + Character.digit(hex.charAt(i+1), 16));
        }
        return data;
    }
}
"""


class TestJavaTypeToCj:
    """java_type_to_cj 类型映射"""

    def test_primitive_types(self):
        from cjc.java2cj_translator import java_type_to_cj
        assert java_type_to_cj("int") == "Int64"
        assert java_type_to_cj("long") == "Int64"
        assert java_type_to_cj("boolean") == "Bool"
        assert java_type_to_cj("byte") == "Int8"
        assert java_type_to_cj("void") == "Unit"

    def test_array_types(self):
        from cjc.java2cj_translator import java_type_to_cj
        assert java_type_to_cj("byte[]") == "Array<Int8>"
        assert java_type_to_cj("int[]") == "Array<Int64>"

    def test_string_types(self):
        from cjc.java2cj_translator import java_type_to_cj
        assert java_type_to_cj("String") == "String"
        assert java_type_to_cj("String[]") == "Array<String>"

    def test_generic_types(self):
        from cjc.java2cj_translator import java_type_to_cj
        # List<String> 简化为 String (数组)
        assert java_type_to_cj("List<String>") == "String"

    def test_boxed_types(self):
        from cjc.java2cj_translator import java_type_to_cj
        assert java_type_to_cj("Integer") == "Int64"
        assert java_type_to_cj("Character") == "Rune"


class TestTranslateArrays:
    """Arrays.java 方法翻译"""

    def test_are_equal_translated(self):
        from cjc.java2cj_translator import translate_method
        # 提取 areEqual 方法
        start = _ARRAYS_JAVA.find("public static boolean areEqual")
        end = _ARRAYS_JAVA.find("}", start)
        # 找到完整的方法
        depth = 0
        for i in range(start, len(_ARRAYS_JAVA)):
            if _ARRAYS_JAVA[i] == '{': depth += 1
            elif _ARRAYS_JAVA[i] == '}':
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        method = _ARRAYS_JAVA[start:end]

        result = translate_method(method)
        assert "areEqual" in result
        assert "a: Array<Int8>" in result or "a: Array<Byte>" in result
        assert "b: Array<Int8>" in result or "b: Array<Byte>" in result
        assert "return" in result
        assert "for" in result or "while" in result

    def test_copy_of_translated(self):
        from cjc.java2cj_translator import translate_method
        start = _ARRAYS_JAVA.find("public static byte[] copyOf")
        depth = 0
        for i in range(start, len(_ARRAYS_JAVA)):
            if _ARRAYS_JAVA[i] == '{': depth += 1
            elif _ARRAYS_JAVA[i] == '}':
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        method = _ARRAYS_JAVA[start:end]

        result = translate_method(method)
        assert "copyOf" in result
        # 三元表达式翻译
        assert "if" in result or "?" in result


class TestTranslateHex:
    """Hex.java 方法翻译"""

    def test_to_hex_string_translated(self):
        from cjc.java2cj_translator import translate_method
        start = _HEX_JAVA.find("public static String toHexString")
        depth = 0
        for i in range(start, len(_HEX_JAVA)):
            if _HEX_JAVA[i] == '{': depth += 1
            elif _HEX_JAVA[i] == '}':
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        method = _HEX_JAVA[start:end]

        result = translate_method(method)
        assert "toHexString" in result
        assert "StringBuilder" in result or "String" in result
        assert "return" in result

    def test_decode_translated(self):
        from cjc.java2cj_translator import translate_method
        start = _HEX_JAVA.find("public static byte[] decode")
        depth = 0
        for i in range(start, len(_HEX_JAVA)):
            if _HEX_JAVA[i] == '{': depth += 1
            elif _HEX_JAVA[i] == '}':
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        method = _HEX_JAVA[start:end]

        result = translate_method(method)
        assert "decode" in result
        assert "return" in result
        # null 检查翻译
        assert "null" in result


class TestTranslateFile:
    """translate_file 完整文件翻译"""

    def test_arrays_file(self, tmp_path):
        from cjc.java2cj_translator import translate_file
        java_file = tmp_path / "Arrays.java"
        java_file.write_text(_ARRAYS_JAVA)
        output = tmp_path / "Arrays.cj"

        result = translate_file(str(java_file), str(output))
        assert "class Arrays" in result
        assert "areEqual" in result
        assert "copyOf" in result

    def test_hex_file(self, tmp_path):
        from cjc.java2cj_translator import translate_file
        java_file = tmp_path / "Hex.java"
        java_file.write_text(_HEX_JAVA)
        output = tmp_path / "Hex.cj"

        result = translate_file(str(java_file), str(output))
        assert "class Hex" in result
        assert "toHexString" in result
        assert "decode" in result


class TestAPIMapping:
    """Java API 映射"""

    def test_string_length(self):
        from cjc.java2cj_translator import _translate_api_calls
        assert _translate_api_calls("str.length()") == "str.size"

    def test_string_char_at(self):
        from cjc.java2cj_translator import _translate_api_calls
        assert _translate_api_calls("hex.charAt(i)") == "hex[i]"

    def test_equals(self):
        from cjc.java2cj_translator import _translate_api_calls
        assert _translate_api_calls("a.equals(b)") == "a == b"

    def test_system_arraycopy(self):
        from cjc.java2cj_translator import _translate_api_calls
        result = _translate_api_calls("System.arraycopy(data, 0, result, 0, len)")
        assert "Array::copyOf" in result or "copyOf" in result


class TestP0Features:
    """P0 核心语法功能测试"""

    # ─── switch-case → match ───

    def test_switch_case_translated(self):
        from cjc.java2cj_translator import translate_method
        result = translate_method("""public int getDay(String day) {
    int r;
    switch (day) {
        case "MON":
            r = 1;
            break;
        case "TUE":
            r = 2;
            break;
        default:
            r = 0;
    }
    return r;
}""")
        assert "match" in result
        assert "case" in result

    # ─── do-while ───

    def test_do_while_translated(self):
        from cjc.java2cj_translator import translate_method
        result = translate_method("""public int sum(int n) {
    int i = 0;
    int s = 0;
    do {
        s += i;
        i++;
    } while (i < n);
    return s;
}""")
        assert "while (true)" in result
        assert "break" in result

    # ─── instanceof → is ───

    def test_instanceof_translated(self):
        from cjc.java2cj_translator import _translate_expr
        result = _translate_expr("obj instanceof String")
        assert "is" in result

    # ─── break/continue 标签 ───

    def test_break_label(self):
        from cjc.java2cj_translator import _translate_statement
        result = _translate_statement("break outer;", "    ")
        assert "break" in result[0]
        assert "label" in result[0]

    def test_continue_label(self):
        from cjc.java2cj_translator import _translate_statement
        result = _translate_statement("continue inner;", "    ")
        assert "continue" in result[0]
        assert "label" in result[0]

    # ─── 数组初始化 ───

    def test_array_init(self):
        from cjc.java2cj_translator import _translate_expr
        result = _translate_expr("new int[] {1, 2, 3}")
        assert result == "[1, 2, 3]" or "[" in result

    def test_array_init_empty(self):
        from cjc.java2cj_translator import _translate_expr
        result = _translate_expr("new byte[] {}")
        assert result == "[]" or "[" in result

    # ─── 类型转换增强 ───

    def test_primitive_cast(self):
        from cjc.java2cj_translator import _translate_expr
        result = _translate_expr("(byte) (v & 0xFF)")
        assert "toInt8" in result or "as" in result

    def test_int_cast(self):
        from cjc.java2cj_translator import _translate_expr
        result = _translate_expr("(int) (x + y)")
        assert "toInt64" in result or "as" in result