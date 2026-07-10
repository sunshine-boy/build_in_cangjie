'''
cjc/java2cj_translator.py — Java→Cangjie 方法体自动翻译器

将 Java 方法体自动翻译为仓颉代码。
支持: if/else, for, while, return, 变量声明, 类型转换, 常见 API 映射。

用法:
    from cjc.java2cj_translator import translate_method
    cj_code = translate_method(\"\"\"
        public static boolean areEqual(byte[] a, byte[] b) {
            if (a == b) return true;
            return false;
        }
    \"\"\")
'''

import re
from typing import List, Tuple, Optional


# ============================================================
#  Java 类型 → Cangjie 类型映射
# ============================================================

_TYPE_MAP = {
    # 基本类型
    "int": "Int64",
    "long": "Int64",
    "short": "Int16",
    "byte": "Int8",
    "char": "Rune",
    "float": "Float32",
    "double": "Float64",
    "boolean": "Bool",
    "void": "Unit",
    # 包装类型
    "Integer": "Int64",
    "Long": "Int64",
    "Short": "Int16",
    "Byte": "Int8",
    "Character": "Rune",
    "Float": "Float32",
    "Double": "Float64",
    "Boolean": "Bool",
    "String": "String",
    "Object": "Any",
    "Class": "Type",
    "Throwable": "Error",
    "Exception": "Error",
    "RuntimeException": "Error",
    "NullPointerException": "Error",
    "IllegalArgumentException": "Error",
    "IllegalStateException": "Error",
    "UnsupportedOperationException": "Error",
    "Arrays": "Array",
    "List": "Array",
    "ArrayList": "Array",
    "Map": "HashMap",
    "HashMap": "HashMap",
    "Set": "HashSet",
    "HashSet": "HashSet",
    "StringBuilder": "StringBuilder",
    "StringBuffer": "StringBuilder",
    "Math": "Math",
    "BigInteger": "BigInt",
    "BigDecimal": "BigDecimal",
}


def java_type_to_cj(java_type: str) -> str:
    """Java 类型 → Cangjie 类型"""
    t = java_type.strip()
    # 数组类型: byte[] → Array<Byte>
    if t.endswith("[]"):
        inner = java_type_to_cj(t[:-2].strip())
        return f"Array<{inner}>"
    # 泛型通配符: ? extends T → T, ? super T → T, ? → Any
    if t == "?":
        return "Any"
    if t.startswith("? extends "):
        return java_type_to_cj(t[10:].strip())
    if t.startswith("? super "):
        return java_type_to_cj(t[8:].strip())
    # 泛型: List<String> → Array<String>
    if "<" in t:
        base = t[:t.index("<")]
        params_raw = t[t.index("<")+1:t.rindex(">")]
        mapped_base = _TYPE_MAP.get(base.strip(), base.strip())
        mapped_params = ", ".join(java_type_to_cj(p.strip()) for p in _split_generic_params(params_raw))
        if mapped_base == "Array":
            return mapped_params  # Array<String> → String (数组简化)
        if mapped_base in ("ArrayList", "List"):
            return f"Array<{mapped_params}>"
        if mapped_base in ("HashMap", "Map"):
            parts = mapped_params.split(", ", 1)
            if len(parts) == 2:
                return f"HashMap<{parts[0]}, {parts[1]}>"
            return f"HashMap<{mapped_params}>"
        return f"{mapped_base}<{mapped_params}>"
    # 简单类型
    return _TYPE_MAP.get(t, t)


def _split_generic_params(params: str) -> list:
    """分割泛型参数, 正确处理嵌套 <>"""
    parts = []
    depth = 0
    current = ""
    for ch in params:
        if ch == '<':
            depth += 1
            current += ch
        elif ch == '>':
            depth -= 1
            current += ch
        elif ch == ',' and depth == 0:
            parts.append(current.strip())
            current = ""
        else:
            current += ch
    if current.strip():
        parts.append(current.strip())
    return parts


# ============================================================
#  Java API → Cangjie API 映射
# ============================================================

_API_MAP = [
    # System.arraycopy(src, srcPos, dest, destPos, len)
    (r'System\.arraycopy\s*\(([^,]+),([^,]+),([^,]+),([^,]+),([^)]+)\)',
     r'Array::copyOf(\1, \5)'),

    # str.length() → str.size
    (r'(\w+)\.length\s*\(\s*\)', r'\1.size'),

    # str.charAt(i) → str[i]
    (r'(\w+)\.charAt\s*\(([^)]+)\)', r'\1[\2]'),

    # str.toCharArray()
    (r'(\w+)\.toCharArray\s*\(\s*\)', r'\1.toArray()'),

    # str.substring(a, b) → str.slice(a, b)
    (r'(\w+)\.substring\s*\(([^)]+)\)', r'\1.slice(\2)'),

    # str.indexOf(c) → str.indexOf(c)
    (r'(\w+)\.indexOf\s*\(([^)]+)\)', r'\1.indexOf(\2)'),

    # sb.append(x) → sb.append(x)
    (r'(\w+)\.append\s*\(([^)]+)\)', r'\1.append(\2)'),

    # str.equals(other) → str == other
    (r'(\w+)\.equals\s*\(([^)]+)\)', r'\1 == \2'),

    # str.isEmpty() → str.isEmpty()
    (r'(\w+)\.isEmpty\s*\(\s*\)', r'\1.size == 0'),

    # Math.max(a, b) → max(a, b)
    (r'Math\.(\w+)\s*\(([^)]+)\)', r'\1(\2)'),

    # array.length (字段) → array.size
    (r'(\w+)\.length\b(?!\s*\()', r'\1.size'),

    # Integer.parseInt(s) → Int64.parse(s)
    (r'Integer\.parseInt\s*\(([^)]+)\)', r'Int64.parse(\1)'),

    # Long.parseLong(s) → Int64.parse(s)
    (r'Long\.parseLong\s*\(([^)]+)\)', r'Int64.parse(\1)'),

    # Double.parseDouble(s) → Float64.parse(s)
    (r'Double\.parseDouble\s*\(([^)]+)\)', r'Float64.parse(\1)'),

    # Character.digit(c, radix) → digit(c, radix)
    (r'Character\.digit\s*\(([^)]+)\)', r'\1'),

    # new StringBuilder() → StringBuilder()
    (r'new\s+StringBuilder\s*\(\s*\)', r'StringBuilder()'),

    # new String(bytes) → String(bytes)
    (r'new\s+String\s*\(([^)]+)\)', r'String(\1)'),

    # new ArrayList<>() → ArrayList()
    (r'new\s+ArrayList\s*<[^>]*>\s*\(\s*\)', r'ArrayList()'),

    # new HashMap<>() → HashMap()
    (r'new\s+HashMap\s*<[^>]*>\s*\(\s*\)', r'HashMap()'),

    # valueOf
    (r'String\.valueOf\s*\(([^)]+)\)', r'\1.toString()'),
    (r'(\w+)\.valueOf\s*\(([^)]+)\)', r'\2'),

    # toString()
    (r'(\w+)\.toString\s*\(\s*\)', r'\1.toString()'),

    # ================================================================
    #  java.util 集合框架
    # ================================================================

    # ArrayList 操作
    (r'(\w+)\.add\s*\(([^)]+)\)', r'\1.append(\2)'),
    (r'(\w+)\.get\s*\(([^)]+)\)', r'\1[\2]'),
    (r'(\w+)\.set\s*\(([^,]+),\s*([^)]+)\)', r'\1[\2] = \3'),
    (r'(\w+)\.size\s*\(\s*\)', r'\1.size'),
    (r'(\w+)\.isEmpty\s*\(\s*\)', r'\1.size == 0'),
    (r'(\w+)\.clear\s*\(\s*\)', r'\1.clear()'),
    (r'(\w+)\.contains\s*\(([^)]+)\)', r'\1.contains(\2)'),
    (r'(\w+)\.remove\s*\(([^)]+)\)', r'\1.remove(\2)'),
    (r'(\w+)\.addAll\s*\(([^)]+)\)', r'\1.appendAll(\2)'),
    (r'(\w+)\.toArray\s*\(\s*\)', r'\1.toArray()'),
    (r'Collections\.sort\s*\(([^)]+)\)', r'sort(\1)'),
    (r'Collections\.reverse\s*\(([^)]+)\)', r'reverse(\1)'),
    (r'Collections\.shuffle\s*\(([^)]+)\)', r'shuffle(\1)'),
    (r'Collections\.min\s*\(([^)]+)\)', r'min(\1)'),
    (r'Collections\.max\s*\(([^)]+)\)', r'max(\1)'),

    # new ArrayList<>(items) → ArrayList(items)
    (r'new\s+ArrayList\s*<[^>]*>\s*\(\s*([^)]+)\)', r'ArrayList(\1)'),

    # HashMap 操作
    (r'(\w+)\.put\s*\(([^,]+),\s*([^)]+)\)', r'\1.put(\2, \3)'),
    (r'(\w+)\.get\s*\(([^)]+)\)', r'\1.get(\2)'),
    (r'(\w+)\.containsKey\s*\(([^)]+)\)', r'\1.containsKey(\2)'),
    (r'(\w+)\.containsValue\s*\(([^)]+)\)', r'\1.containsValue(\2)'),
    (r'(\w+)\.keySet\s*\(\s*\)', r'\1.keys'),
    (r'(\w+)\.values\s*\(\s*\)', r'\1.values'),
    (r'(\w+)\.entrySet\s*\(\s*\)', r'\1.entries'),
    (r'(\w+)\.remove\s*\(([^)]+)\)', r'\1.remove(\2)'),
    (r'new\s+HashMap\s*<[^>]*>\s*\(\s*\)', r'HashMap()'),

    # HashSet
    (r'new\s+HashSet\s*<[^>]*>\s*\(\s*\)', r'HashSet()'),
    (r'(\w+)\.add\s*\(([^)]+)\)', r'\1.add(\2)'),

    # ================================================================
    #  java.io / java.nio 文件与IO
    # ================================================================

    (r'new\s+File\s*\(([^)]+)\)', r'File(\1)'),
    (r'(\w+)\.exists\s*\(\s*\)', r'\1.exists()'),
    (r'(\w+)\.isFile\s*\(\s*\)', r'\1.isFile()'),
    (r'(\w+)\.isDirectory\s*\(\s*\)', r'\1.isDir()'),
    (r'(\w+)\.getName\s*\(\s*\)', r'\1.name'),
    (r'(\w+)\.getPath\s*\(\s*\)', r'\1.path'),
    (r'(\w+)\.getAbsolutePath\s*\(\s*\)', r'\1.absPath'),
    (r'(\w+)\.length\s*\(\s*\)', r'\1.fileSize'),
    (r'(\w+)\.mkdirs\s*\(\s*\)', r'\1.mkdirs()'),
    (r'(\w+)\.delete\s*\(\s*\)', r'\1.delete()'),
    (r'(\w+)\.listFiles\s*\(\s*\)', r'\1.listFiles()'),
    (r'(\w+)\.read\s*\(\s*\)', r'\1.read()'),
    (r'(\w+)\.read\s*\(([^)]+)\)', r'\1.read(\2)'),
    (r'(\w+)\.write\s*\(([^)]+)\)', r'\1.write(\2)'),
    (r'(\w+)\.close\s*\(\s*\)', r'\1.close()'),
    (r'(\w+)\.flush\s*\(\s*\)', r'\1.flush()'),

    # ================================================================
    #  java.math 大数
    # ================================================================

    (r'BigInteger\.valueOf\s*\(([^)]+)\)', r'BigInt(\1)'),
    (r'new\s+BigInteger\s*\(([^)]+)\)', r'BigInt(\1)'),
    (r'BigDecimal\.valueOf\s*\(([^)]+)\)', r'BigDecimal(\1)'),
    (r'new\s+BigDecimal\s*\(([^)]+)\)', r'BigDecimal(\1)'),
    (r'(\w+)\.add\s*\(([^)]+)\)', r'\1 + \2'),
    (r'(\w+)\.subtract\s*\(([^)]+)\)', r'\1 - \2'),
    (r'(\w+)\.multiply\s*\(([^)]+)\)', r'\1 * \2'),
    (r'(\w+)\.divide\s*\(([^)]+)\)', r'\1 / \2'),
    (r'(\w+)\.remainder\s*\(([^)]+)\)', r'\1 % \2'),
    (r'(\w+)\.compareTo\s*\(([^)]+)\)', r'\1.compareTo(\2)'),
    (r'(\w+)\.abs\s*\(\s*\)', r'\1.abs()'),
    (r'(\w+)\.negate\s*\(\s*\)', r'-\1'),
    (r'(\w+)\.pow\s*\(([^)]+)\)', r'\1.pow(\2)'),
    (r'(\w+)\.signum\s*\(\s*\)', r'\1.sign()'),

    # ================================================================
    #  java.security 安全
    # ================================================================

    (r'MessageDigest\.getInstance\s*\(([^)]+)\)', r'MessageDigest(\1)'),
    (r'(\w+)\.digest\s*\(\s*\)', r'\1.digest()'),
    (r'(\w+)\.digest\s*\(([^)]+)\)', r'\1.digest(\2)'),
    (r'(\w+)\.update\s*\(([^)]+)\)', r'\1.update(\2)'),
    (r'(\w+)\.reset\s*\(\s*\)', r'\1.reset()'),
    (r'Signature\.getInstance\s*\(([^)]+)\)', r'Signature(\1)'),
    (r'(\w+)\.initSign\s*\(([^)]+)\)', r'\1.initSign(\2)'),
    (r'(\w+)\.initVerify\s*\(([^)]+)\)', r'\1.initVerify(\2)'),
    (r'(\w+)\.sign\s*\(\s*\)', r'\1.sign()'),
    (r'(\w+)\.verify\s*\(([^)]+)\)', r'\1.verify(\2)'),
    (r'Cipher\.getInstance\s*\(([^)]+)\)', r'Cipher(\1)'),
    (r'(\w+)\.init\s*\(([^)]+)\)', r'\1.init(\2)'),
    (r'(\w+)\.doFinal\s*\(([^)]+)\)', r'\1.doFinal(\2)'),
    (r'(\w+)\.doFinal\s*\(\s*\)', r'\1.doFinal()'),
    (r'KeyGenerator\.getInstance\s*\(([^)]+)\)', r'KeyGenerator(\1)'),
    (r'(\w+)\.generateKey\s*\(\s*\)', r'\1.generateKey()'),
    (r'new\s+SecureRandom\s*\(\s*\)', r'Random()'),
    (r'(\w+)\.nextBytes\s*\(([^)]+)\)', r'\1.nextBytes(\2)'),

    # ================================================================
    #  java.util.regex 正则
    # ================================================================

    (r'Pattern\.compile\s*\(([^)]+)\)', r'Regex(\1)'),
    (r'(\w+)\.matcher\s*\(([^)]+)\)', r'\1.matches(\2)'),
    (r'(\w+)\.matches\s*\(\s*\)', r'\1.matches()'),
    (r'(\w+)\.find\s*\(\s*\)', r'\1.find()'),
    (r'(\w+)\.group\s*\(([^)]+)\)', r'\1.group(\2)'),
    (r'(\w+)\.group\s*\(\s*\)', r'\1.group()'),
    (r'(\w+)\.start\s*\(\s*\)', r'\1.start()'),
    (r'(\w+)\.end\s*\(\s*\)', r'\1.end()'),
    (r'(\w+)\.replaceAll\s*\(([^,]+),\s*([^)]+)\)', r'\1.replaceAll(\2, \3)'),
    (r'(\w+)\.replaceFirst\s*\(([^,]+),\s*([^)]+)\)', r'\1.replaceFirst(\2, \3)'),
    (r'(\w+)\.split\s*\(([^)]+)\)', r'\1.split(\2)'),

    # ================================================================
    #  java.util 日期/时间/Optional/Arrays
    # ================================================================

    (r'new\s+Date\s*\(\s*\)', r'DateTime.now()'),
    (r'(\w+)\.getTime\s*\(\s*\)', r'\1.timestamp()'),
    (r'(\w+)\.before\s*\(([^)]+)\)', r'\1 < \2'),
    (r'(\w+)\.after\s*\(([^)]+)\)', r'\1 > \2'),
    (r'Optional\.of\s*\(([^)]+)\)', r'Option(\1)'),
    (r'Optional\.ofNullable\s*\(([^)]+)\)', r'Option(\1)'),
    (r'Optional\.empty\s*\(\s*\)', r'Option::None'),
    (r'(\w+)\.isPresent\s*\(\s*\)', r'\1.isSome()'),
    (r'(\w+)\.get\s*\(\s*\)', r'\1.get()'),
    (r'(\w+)\.orElse\s*\(([^)]+)\)', r'\1.orElse(\2)'),
    (r'(\w+)\.orElseGet\s*\(([^)]+)\)', r'\1.orElse(\2)'),
    (r'(\w+)\.ifPresent\s*\(([^)]+)\)', r'\1.ifSome(\2)'),
    (r'Arrays\.asList\s*\(([^)]+)\)', r'[\1]'),
    (r'Arrays\.sort\s*\(([^)]+)\)', r'sort(\1)'),
    (r'Arrays\.binarySearch\s*\(([^,]+),\s*([^)]+)\)', r'binarySearch(\1, \2)'),
    (r'Arrays\.copyOf\s*\(([^)]+)\)', r'Array::copyOf(\1)'),
    (r'Arrays\.fill\s*\(([^,]+),\s*([^)]+)\)', r'\1.fill(\2)'),
    (r'Arrays\.toString\s*\(([^)]+)\)', r'\1.toString()'),

    # ================================================================
    #  java.lang 常用
    # ================================================================

    (r'System\.currentTimeMillis\s*\(\s*\)', r'time()'),
    (r'System\.nanoTime\s*\(\s*\)', r'time()'),
    (r'System\.exit\s*\(([^)]+)\)', r'exit(\1)'),
    (r'System\.gc\s*\(\s*\)', r'gc()'),
    (r'System\.in\b', r'stdin'),
    (r'System\.out\b', r'stdout'),
    (r'System\.err\b', r'stderr'),
    (r'System\.arraycopy\s*\(([^)]+)\)', r'Array::copyOf(\1)'),
    (r'Math\.abs\s*\(([^)]+)\)', r'abs(\1)'),
    (r'Math\.min\s*\(([^)]+)\)', r'min(\1)'),
    (r'Math\.max\s*\(([^)]+)\)', r'max(\1)'),
    (r'Math\.sqrt\s*\(([^)]+)\)', r'sqrt(\1)'),
    (r'Math\.pow\s*\(([^,]+),\s*([^)]+)\)', r'pow(\1, \2)'),
    (r'Math\.floor\s*\(([^)]+)\)', r'floor(\1)'),
    (r'Math\.ceil\s*\(([^)]+)\)', r'ceil(\1)'),
    (r'Math\.round\s*\(([^)]+)\)', r'round(\1)'),
    (r'Math\.random\s*\(\s*\)', r'random()'),
    (r'Math\.sin\s*\(([^)]+)\)', r'sin(\1)'),
    (r'Math\.cos\s*\(([^)]+)\)', r'cos(\1)'),
    (r'Math\.tan\s*\(([^)]+)\)', r'tan(\1)'),
    (r'Math\.log\s*\(([^)]+)\)', r'log(\1)'),
    (r'Math\.exp\s*\(([^)]+)\)', r'exp(\1)'),
    (r'Integer\.toHexString\s*\(([^)]+)\)', r'\1.toHexString()'),
    (r'Integer\.toBinaryString\s*\(([^)]+)\)', r'\1.toBinaryString()'),
    (r'Integer\.bitCount\s*\(([^)]+)\)', r'\1.bitCount()'),
    (r'Integer\.highestOneBit\s*\(([^)]+)\)', r'\1.highestOneBit()'),
    (r'Integer\.lowestOneBit\s*\(([^)]+)\)', r'\1.lowestOneBit()'),
    (r'Integer\.numberOfLeadingZeros\s*\(([^)]+)\)', r'\1.leadingZeros()'),
    (r'Integer\.numberOfTrailingZeros\s*\(([^)]+)\)', r'\1.trailingZeros()'),
    (r'String\.format\s*\(([^)]+)\)', r'format(\1)'),
    (r'String\.join\s*\(([^)]+)\)', r'join(\1)'),
    (r'String\.copyValueOf\s*\(([^)]+)\)', r'String(\1)'),
    (r'System\.getProperty\s*\(([^)]+)\)', r'env(\1)'),
    (r'System\.getenv\s*\(([^)]+)\)', r'env(\1)'),
    (r'System\.identityHashCode\s*\(([^)]+)\)', r'identityHash(\1)'),
    (r'Class\.forName\s*\(([^)]+)\)', r'Type.forName(\1)'),
    (r'(\w+)\.getClass\s*\(\s*\)', r'\1.type'),
    (r'(\w+)\.hashCode\s*\(\s*\)', r'\1.hash()'),
    (r'(\w+)\.clone\s*\(\s*\)', r'\1.clone()'),
    (r'(\w+)\.trim\s*\(\s*\)', r'\1.trim()'),
    (r'(\w+)\.toLowerCase\s*\(\s*\)', r'\1.lower()'),
    (r'(\w+)\.toUpperCase\s*\(\s*\)', r'\1.upper()'),
    (r'(\w+)\.startsWith\s*\(([^)]+)\)', r'\1.startsWith(\2)'),
    (r'(\w+)\.endsWith\s*\(([^)]+)\)', r'\1.endsWith(\2)'),
    (r'(\w+)\.contains\s*\(([^)]+)\)', r'\1.contains(\2)'),
    (r'(\w+)\.replace\s*\(([^,]+),\s*([^)]+)\)', r'\1.replace(\2, \3)'),
    (r'(\w+)\.replaceAll\s*\(([^,]+),\s*([^)]+)\)', r'\1.replaceAll(\2, \3)'),
    (r'(\w+)\.matches\s*\(([^)]+)\)', r'\1.matches(\2)'),
    (r'(\w+)\.concat\s*\(([^)]+)\)', r'\1 + \2'),
    (r'(\w+)\.format\s*\(([^)]+)\)', r'\1.format(\2)'),
    (r'(\w+)\.intern\s*\(\s*\)', r'\1'),
]


def _translate_api_calls(expr: str) -> str:
    """翻译 Java API 调用到 Cangjie"""
    result = expr
    for pattern, replacement in _API_MAP:
        result = re.sub(pattern, replacement, result)
    return result


# ============================================================
#  表达式翻译
# ============================================================

def _translate_expr(expr: str) -> str:
    """翻译 Java 表达式到 Cangjie"""
    expr = expr.strip()

    # 去除末尾分号
    if expr.endswith(";"):
        expr = expr[:-1].strip()

    # 三元表达式: cond ? a : b → if(cond) a else b
    ternary = re.match(r'^(.*?)\s*\?\s*(.*?)\s*:\s*(.+)$', expr)
    if ternary:
        cond = _translate_expr(ternary.group(1))
        true_val = _translate_expr(ternary.group(2))
        false_val = _translate_expr(ternary.group(3))
        return f"(if({cond}) {{ {true_val} }} else {{ {false_val} }})"

    # 类型转换增强: (int), (long), (byte), (Type) expr
    cast = re.match(r'^\s*\(\s*(\w+(?:\[\])?\s*)\)\s*(.+)$', expr)
    if cast:
        cj_type = java_type_to_cj(cast.group(1).strip())
        inner = _translate_expr(cast.group(2))
        if cj_type in ("Int8", "Int16", "Int64", "Float32", "Float64"):
            return f"{inner}.to{cj_type}()"
        return f"({inner} as {cj_type})"

    # instanceof → is
    instanceof_m = re.match(r'^(.+?)\s+instanceof\s+(\w+(?:\[\])?)$', expr)
    if instanceof_m:
        obj = _translate_expr(instanceof_m.group(1))
        cj_type = java_type_to_cj(instanceof_m.group(2))
        return f"({obj} is {cj_type})"

    # 数组初始化: new int[] {1, 2, 3} → [1, 2, 3]
    arr_init = re.match(r'^new\s+\w+\[\]\s*\{(.*?)\}\s*$', expr)
    if arr_init:
        elements = arr_init.group(1).strip()
        if elements:
            translated = ", ".join(_translate_expr(e.strip()) for e in elements.split(",") if e.strip())
            return f"[{translated}]"
        return "[]"

    # new 表达式: new Type(args) → Type(args)
    new_expr = re.match(r'^new\s+(\w+)\s*\(([^)]*)\)\s*$', expr)
    if new_expr:
        type_name = new_expr.group(1)
        args = new_expr.group(2)
        cj_type = _TYPE_MAP.get(type_name, type_name)
        translated_args = _translate_expr(args) if args else ""
        return f"{cj_type}({translated_args})"

    # new 数组: new byte[len] → Array<Byte>(len)
    new_arr = re.match(r'^new\s+(\w+)\s*\[([^\]]*)\]', expr)
    if new_arr:
        cj_type = java_type_to_cj(f"{new_arr.group(1)}[]")
        size = _translate_expr(new_arr.group(2))
        return f"{cj_type}({size})"

    # 翻译 API 调用
    expr = _translate_api_calls(expr)

    # Lambda 表达式: (x, y) -> expr → { x, y => expr }
    lambda_m = re.match(r'^\(([^)]*)\)\s*->\s*(.+)$', expr)
    if lambda_m:
        params = lambda_m.group(1).strip()
        body = lambda_m.group(2).strip()
        if params:
            cj_params = ", ".join(p.strip() for p in params.split(",") if p.strip())
            return f"{{ {cj_params} => {_translate_expr(body)} }}"
        return f"{{ () => {_translate_expr(body)} }}"

    # 字符串拼接: "a" + x + "b" → "a" + x + "b" (Cangjie 也支持 +)
    # 但需要确保非字符串类型调用 toString()

    # null → null
    expr = re.sub(r'\bnull\b', 'null', expr)

    # true/false → true/false (Cangjie 也小写)
    expr = re.sub(r'\btrue\b', 'true', expr)
    expr = re.sub(r'\bfalse\b', 'false', expr)

    # this. → this.
    expr = re.sub(r'\bthis\.', 'this.', expr)

    # 管道操作符: 嵌套调用 foo(bar(x)) → x |> bar |> foo
    # 仅对单参数调用优化
    pipe_m = re.match(r'^(\w+)\((\w+)\(([^)]+)\)\)$', expr)
    if pipe_m:
        outer = pipe_m.group(1)
        inner = pipe_m.group(2)
        arg = pipe_m.group(3)
        return f"{arg} |> {inner} |> {outer}"

    return expr


# ============================================================
#  语句翻译
# ============================================================

def _translate_statement(stmt: str, indent: str = "    ") -> List[str]:
    """翻译单个 Java 语句到 Cangjie"""
    stmt = stmt.strip()
    if not stmt:
        return []

    # 块注释
    if stmt.startswith("/*") or stmt.startswith("*"):
        return [f"{indent}// {stmt.strip('/*').strip('*/').strip()}"]

    # 行注释
    if stmt.startswith("//"):
        return [f"{indent}{stmt}"]

    # 空语句
    if stmt == ";" or stmt == "":
        return []

    lines = []

    # switch-case → match 表达式
    switch_match = re.match(r'^switch\s*\((.+)\)\s*\{?\s*(.*?)\s*\}?\s*$', stmt, re.DOTALL)
    if switch_match:
        switch_var = _translate_expr(switch_match.group(1))
        switch_body = switch_match.group(2).strip()
        lines.append(f"{indent}match ({switch_var}) {{")
        # 提取 case 分支
        cases = re.findall(r'case\s+(.+?)\s*:\s*(.*?)(?=case\s|default|$)', switch_body, re.DOTALL)
        for case_val, case_body in cases:
            val = _translate_expr(case_val.strip())
            body = case_body.strip().replace('break;', '').strip()
            lines.append(f"{indent}    case {val} =>")
            if body:
                lines.extend(_translate_statement(body, indent + "    "))
        default_m = re.search(r'default\s*:\s*(.*?)(?=\})', switch_body, re.DOTALL)
        if default_m and default_m.group(1).strip():
            default_body = default_m.group(1).strip().replace('break;', '').strip()
            lines.append(f"{indent}    case _ =>")
            lines.extend(_translate_statement(default_body, indent + "    "))
        lines.append(f"{indent}}}")
        return lines

    # if-else
    if_match = re.match(r'^if\s*\((.+)\)\s*\{?\s*(.*?)\s*\}?\s*(else\s*\{?\s*(.*?)\s*\}?)?$', stmt, re.DOTALL)
    if if_match:
        cond = _translate_expr(if_match.group(1))
        then_body = if_match.group(2).strip()
        else_clause = if_match.group(3)

        lines.append(f"{indent}if ({cond}) {{")
        if then_body:
            lines.extend(_translate_statement(then_body, indent + "    "))
        lines.append(f"{indent}}}")

        if else_clause:
            else_match = re.match(r'else\s*\{?\s*(.*?)\s*\}?\s*$', else_clause, re.DOTALL)
            if else_match:
                else_body = else_match.group(1).strip()
                if else_body:
                    lines.append(f"{indent}else {{")
                    lines.extend(_translate_statement(else_body, indent + "    "))
                    lines.append(f"{indent}}}")
        return lines

    # for 循环: for(int i=0; i<n; i++)
    for_match = re.match(r'^for\s*\((.+?);\s*(.+?);\s*(.+?)\)\s*\{?\s*(.*?)\s*\}?\s*$', stmt, re.DOTALL)
    if for_match:
        init = for_match.group(1).strip()
        cond = _translate_expr(for_match.group(2))
        update = for_match.group(3).strip()
        body = for_match.group(4).strip()

        # 解析 init 中的变量声明
        var_match = re.match(r'(\w+(?:\[\])?)\s+(\w+)\s*=\s*(.*)', init)
        if var_match:
            var_type = var_match.group(1)
            var_name = var_match.group(2)
            var_init = var_match.group(3)
            cj_var_type = java_type_to_cj(var_type)
            # 优化: for (i in 0..n) 模式
            range_match = re.match(r'(\w+)\s*<\s*(.+)', cond)
            if range_match and range_match.group(1) == var_name:
                upper = _translate_expr(range_match.group(2))
                lines.append(f"{indent}for ({var_name} in 0..{upper}) {{")
                if body:
                    lines.extend(_translate_block(body, indent + "    "))
                lines.append(f"{indent}}}")
                return lines
            # 普通 for 循环
            lines.append(f"{indent}var {var_name} = {_translate_expr(var_init)}")
            lines.append(f"{indent}while ({cond}) {{")
            if body:
                lines.extend(_translate_block(body, indent + "    "))
            lines.append(f"{indent}    {_translate_expr(update)}")
            lines.append(f"{indent}}}")
            return lines

        # 无 init 变量的 for
        lines.append(f"{indent}while ({cond}) {{")
        if body:
            lines.extend(_translate_block(body, indent + "    "))
        lines.append(f"{indent}    {_translate_expr(update)}")
        lines.append(f"{indent}}}")
        return lines

    # for-each 循环: for(Type x : items)
    foreach_match = re.match(r'^for\s*\((\w+(?:\[\])?)\s+(\w+)\s*:\s*(.+?)\)\s*\{?\s*(.*?)\s*\}?\s*$', stmt, re.DOTALL)
    if foreach_match:
        item_type = foreach_match.group(1)
        item_name = foreach_match.group(2)
        collection = _translate_expr(foreach_match.group(3))
        body = foreach_match.group(4).strip()
        lines.append(f"{indent}for ({item_name} in {collection}) {{")
        if body:
            lines.extend(_translate_block(body, indent + "    "))
        lines.append(f"{indent}}}")
        return lines

    # while 循环
    while_match = re.match(r'^while\s*\((.+)\)\s*\{?\s*(.*?)\s*\}?\s*$', stmt, re.DOTALL)
    if while_match:
        cond = _translate_expr(while_match.group(1))
        body = while_match.group(2).strip()
        lines.append(f"{indent}while ({cond}) {{")
        if body:
            lines.extend(_translate_block(body, indent + "    "))
        lines.append(f"{indent}}}")
        return lines

    # do-while 循环
    do_match = re.match(r'^do\s*\{?\s*(.*?)\s*\}?\s*while\s*\((.+)\)\s*;?\s*$', stmt, re.DOTALL)
    if do_match:
        body = do_match.group(1).strip()
        cond = _translate_expr(do_match.group(2))
        lines.append(f"{indent}while (true) {{")
        if body:
            lines.extend(_translate_block(body, indent + "    "))
        lines.append(f"{indent}    if (!({cond})) {{")
        lines.append(f"{indent}        break")
        lines.append(f"{indent}    }}")
        lines.append(f"{indent}}}")
        return lines

    # try-catch (含多 catch + finally)
    try_match = re.match(r'^try\s*\{?\s*(.*?)\s*\}?\s*(.*?)$', stmt, re.DOTALL)
    if try_match and 'catch' in stmt[:30]:
        try_body = try_match.group(1).strip()
        rest = try_match.group(2).strip()
        lines.append(f"{indent}try {{")
        if try_body:
            lines.extend(_translate_block(try_body, indent + "    "))
        lines.append(f"{indent}}}")

        # 提取所有 catch 块
        catch_blocks = re.findall(r'catch\s*\(([^)]+)\)\s*\{?\s*(.*?)\s*\}?\s*', rest, re.DOTALL)
        for catch_param, catch_body in catch_blocks:
            catch_param = catch_param.strip()
            catch_body = catch_body.strip()
            # 多异常: catch (A | B e)
            if '|' in catch_param:
                types_part = catch_param.split('|')
                var_name = types_part[-1].strip().split()[-1] if ' ' in types_part[-1] else 'e'
            else:
                var_name = catch_param.split()[-1] if ' ' in catch_param else catch_param
            lines.append(f"{indent}catch ({var_name}) {{")
            if catch_body:
                lines.extend(_translate_block(catch_body, indent + "    "))
            lines.append(f"{indent}}}")

        # finally 块
        finally_m = re.search(r'finally\s*\{?\s*(.*?)\s*\}?\s*$', rest, re.DOTALL)
        if finally_m:
            finally_body = finally_m.group(1).strip()
            lines.append(f"{indent}finally {{")
            if finally_body:
                lines.extend(_translate_block(finally_body, indent + "    "))
            lines.append(f"{indent}}}")
        return lines

    # try-with-resources: try (Type x = expr) { ... }
    try_res = re.match(r'^try\s*\(\s*(\w+(?:\[\])?)\s+(\w+)\s*=\s*(.+?)\s*\)\s*\{?\s*(.*?)\s*\}?\s*$', stmt, re.DOTALL)
    if try_res:
        res_type = try_res.group(1)
        res_name = try_res.group(2)
        res_init = _translate_expr(try_res.group(3))
        res_body = try_res.group(4).strip()
        cj_type = java_type_to_cj(res_type)
        lines.append(f"{indent}// try-with-resources")
        lines.append(f"{indent}var {res_name}: {cj_type} = {res_init}")
        lines.append(f"{indent}try {{")
        if res_body:
            lines.extend(_translate_block(res_body, indent + "    "))
        lines.append(f"{indent}}} finally {{")
        lines.append(f"{indent}    {res_name}.close()")
        lines.append(f"{indent}}}")
        return lines

    # return 语句
    return_match = re.match(r'^return\s*(.*?);?\s*$', stmt)
    if return_match:
        val = return_match.group(1).strip()
        if val:
            return [f"{indent}return {_translate_expr(val)}"]
        return [f"{indent}return"]

    # throw 语句
    throw_match = re.match(r'^throw\s+(new\s+)?(\w+)\s*\(([^)]*)\)\s*;?\s*$', stmt)
    if throw_match:
        exc_type = throw_match.group(2)
        exc_msg = throw_match.group(3)
        cj_type = _TYPE_MAP.get(exc_type, exc_type)
        if exc_msg:
            return [f"{indent}throw {cj_type}({_translate_expr(exc_msg)})"]
        return [f"{indent}throw {cj_type}()"]

    # break [label];
    break_m = re.match(r'^break\s+(\w+)\s*;?\s*$', stmt)
    if break_m:
        return [f"{indent}break  // label: {break_m.group(1)} (Cangjie 不支持标签)"]
    if re.match(r'^break\s*;?\s*$', stmt):
        return [f"{indent}break"]

    # continue [label];
    continue_m = re.match(r'^continue\s+(\w+)\s*;?\s*$', stmt)
    if continue_m:
        return [f"{indent}continue  // label: {continue_m.group(1)} (Cangjie 不支持标签)"]
    if re.match(r'^continue\s*;?\s*$', stmt):
        return [f"{indent}continue"]

    # 变量声明: Type name = expr;
    var_decl = re.match(r'^(\w+(?:\[\])?(?:<[^>]+>)?)\s+(\w+)\s*=\s*(.+?);?\s*$', stmt)
    if var_decl:
        var_type = java_type_to_cj(var_decl.group(1))
        var_name = var_decl.group(2)
        var_init = _translate_expr(var_decl.group(3))
        # P4-1: 可空类型: 如果初始值为 null, 类型加 ?
        if var_init == "null":
            nullable_type = f"{var_type}?"
            return [f"{indent}var {var_name}: {nullable_type} = {var_init}"]
        # P4-2: 默认用 let (不可变)
        return [f"{indent}let {var_name}: {var_type} = {var_init}"]

    # 变量声明无初始化: Type name;
    var_decl_only = re.match(r'^(\w+(?:\[\])?(?:<[^>]+>)?)\s+(\w+)\s*;?\s*$', stmt)
    if var_decl_only:
        var_type = java_type_to_cj(var_decl_only.group(1))
        var_name = var_decl_only.group(2)
        return [f"{indent}var {var_name}: {var_type}"]

    # 赋值/表达式语句 (非声明, 所以用 var 可变)
    return [f"{indent}{_translate_expr(stmt)}"]


def _translate_block(body: str, indent: str = "    ") -> List[str]:
    """翻译代码块（多行语句）"""
    if not body.strip():
        return []

    lines = []
    # 按语句分割
    stmts = _split_statements(body)
    for stmt in stmts:
        lines.extend(_translate_statement(stmt, indent))
    return lines


def _split_statements(body: str) -> List[str]:
    """将代码块分割为语句列表，正确处理块嵌套和括号"""
    stmts = []
    current = ""
    depth = 0       # {} 深度
    paren_depth = 0  # () 深度 (防止 for 循环头部的 ; 被当作语句分隔符)
    in_string = False
    string_char = None
    i = 0
    while i < len(body):
        ch = body[i]

        # 字符串处理
        if in_string:
            current += ch
            if ch == '\\' and i + 1 < len(body):
                i += 1
                current += body[i]
            elif ch == string_char:
                in_string = False
            i += 1
            continue

        if ch in ('"', "'"):
            in_string = True
            string_char = ch
            current += ch
            i += 1
            continue

        if ch == '(':
            paren_depth += 1
            current += ch
        elif ch == ')':
            paren_depth -= 1
            current += ch
        elif ch == '{':
            depth += 1
            current += ch
        elif ch == '}':
            depth -= 1
            current += ch
            # 块结束时, 如果 depth == 0 且当前不是空行, 结束当前语句
            # 但 do-while 例外: } while → 不分割
            if depth == 0 and current.strip():
                # 检查后面是否紧跟着 while (do-while 循环)
                remaining = body[i+1:].lstrip()
                if remaining.startswith("while"):
                    pass  # do-while, 不分割
                else:
                    stmts.append(current.strip())
                    current = ""
        elif ch == ';' and depth == 0 and paren_depth == 0:
            current += ch
            stmts.append(current.strip())
            current = ""
        elif ch == '\n' and depth == 0:
            if current.strip():
                if not current.strip().startswith("//") and not current.strip().startswith("/*"):
                    pass  # 格式化的代码块中可能包含控制流
                else:
                    stmts.append(current.strip())
                    current = ""
            # 处理注释行
            rest = body[i:].strip()
            if rest.startswith("//"):
                nl = rest.find('\n')
                if nl == -1:
                    stmts.append(rest.strip())
                    break
                stmts.append(rest[:nl].strip())
                i += nl + 1
                continue
            elif rest.startswith("/*"):
                end = rest.find("*/")
                if end != -1:
                    stmts.append(rest[:end+2].strip())
                    i += end + 2
                    continue
        else:
            current += ch
        i += 1

    if current.strip():
        stmts.append(current.strip())
    return stmts


def _extract_method_body(java_method: str) -> str:
    """从 Java 方法声明中提取方法体"""
    brace_start = java_method.find('{')
    if brace_start == -1:
        return ""
    # 找到匹配的 }
    depth = 0
    for i in range(brace_start, len(java_method)):
        if java_method[i] == '{':
            depth += 1
        elif java_method[i] == '}':
            depth -= 1
            if depth == 0:
                return java_method[brace_start+1:i]
    return java_method[brace_start+1:]


def _extract_method_signature(java_method: str) -> Tuple[str, str, str]:
    """从 Java 方法声明中提取 (返回类型, 方法名, 参数列表)"""
    sig = java_method.split('{')[0].strip()
    # 去除注解
    sig = re.sub(r'@\w+(?:\([^)]*\))?', '', sig).strip()
    # 解析修饰符和方法签名
    # public static boolean areEqual(byte[] a, byte[] b)
    parts = sig.split('(')
    if len(parts) < 2:
        return ("void", "unknown", "")
    head = parts[0].strip()
    params = '(' + parts[1] if '(' not in sig[:1] else sig[sig.index('('):]

    # 解析参数列表
    param_str = params[1:params.rindex(')')].strip() if ')' in params else ""
    # 提取返回类型和方法名
    tokens = head.split()
    if len(tokens) >= 2:
        ret_type = tokens[-2]
        method_name = tokens[-1]
    else:
        return ("void", "unknown", param_str)

    return (ret_type, method_name, param_str)


def translate_method(java_code: str, indent: str = "    ") -> str:
    """翻译 Java 方法体到 Cangjie

    Args:
        java_code: 完整的 Java 方法声明 (含方法体)
        indent: 缩进字符串

    Returns:
        Cangjie 方法代码
    """
    body = _extract_method_body(java_code)
    ret_type, method_name, params = _extract_method_signature(java_code)

    # 翻译参数列表 (含可变参数 ... → Array<T>)
    cj_params = []
    has_varargs = "..." in java_code
    if params:
        for param in params.split(","):
            param = param.strip()
            if not param:
                continue
            # 可变参数: Type... name → name: Array<T>
            if param.endswith("..."):
                base_type = param[:-3].strip()
                param_name = base_type.split()[-1] if " " in base_type else "args"
                base_type_clean = " ".join(base_type.split()[:-1]) if " " in base_type else base_type
                cj_type = java_type_to_cj(base_type_clean + "[]")
                cj_params.append(f"{param_name}: {cj_type}")
                continue
            # 解析 "Type name" 或 "Type[] name"
            parts = param.rsplit(" ", 1)
            if len(parts) == 2:
                java_type = parts[0].strip()
                param_name = parts[1].strip()
                cj_type = java_type_to_cj(java_type)
                cj_params.append(f"{param_name}: {cj_type}")

    cj_ret_type = java_type_to_cj(ret_type)
    cj_ret = f": {cj_ret_type}" if cj_ret_type != "Unit" else ""

    # 检测修饰符
    sig = java_code.split('{')[0].strip()
    is_static = "static" in sig
    is_abstract = "abstract" in sig
    modifier = "static " if is_static else ""

    lines = [
        f"{indent}{modifier}public func {method_name}({', '.join(cj_params)}){cj_ret} {{",
    ]

    if is_abstract:
        lines.append(f"{indent}    // abstract method - no implementation")
    elif body.strip():
        translated = _translate_block(body, indent)
        lines.extend(translated)

    lines.append(f"{indent}}}")
    return "\n".join(lines)


def translate_file(java_file_path: str, output_path: str = None) -> str:
    """翻译 Java 文件到 Cangjie

    Args:
        java_file_path: Java 源文件路径
        output_path: 可选输出路径

    Returns:
        Cangjie 代码字符串
    """
    with open(java_file_path) as f:
        java_content = f.read()

    # 提取包名
    pkg_match = re.search(r'package\s+([\w.]+)\s*;', java_content)
    package = pkg_match.group(1) if pkg_match else ""

    # 提取类名
    class_match = re.search(r'(?:public\s+)?(?:class|interface)\s+(\w+)', java_content)
    class_name = class_match.group(1) if class_match else "Unknown"

    # 提取 import
    imports = re.findall(r'import\s+([\w.*]+)\s*;', java_content)

    # 提取方法
    methods = re.findall(r'(?:public|private|protected)\s+(?:static\s+)?(?:\w+(?:\[\])?)\s+\w+\s*\([^)]*\)\s*(?:\{|throws)', java_content)

    lines = [
        f"// 自动翻译自: {package}.{class_name}",
        f"// 源文件: {java_file_path}",
        "",
    ]

    # 添加 import 映射
    for imp in imports:
        if imp.startswith("java.") or imp.startswith("org."):
            continue  # 标准库跳过
        cj_module = imp.rsplit(".", 1)[0].replace(".", "::")
        lines.append(f"use {cj_module}")

    if imports:
        lines.append("")

    # 类声明
    lines.append(f"class {class_name} {{")
    lines.append("")

    for method_code in methods:
        full_method = ""
        # 找到完整的方法声明
        start = java_content.find(method_code)
        if start != -1:
            end = java_content.find('}', start)
            if end != -1:
                # 找到匹配的 }
                depth = 0
                for i in range(start, len(java_content)):
                    if java_content[i] == '{':
                        depth += 1
                    elif java_content[i] == '}':
                        depth -= 1
                        if depth == 0:
                            full_method = java_content[start:i+1]
                            break
        if full_method:
            try:
                cj_method = translate_method(full_method, "    ")
                lines.append(cj_method)
                lines.append("")
            except Exception:
                pass

    lines.append("}")

    result = "\n".join(lines)

    if output_path:
        from .io_helpers import save_text
        save_text(output_path, result)

    return result