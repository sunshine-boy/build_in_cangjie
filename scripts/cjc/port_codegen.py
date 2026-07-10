"""cjc/port_codegen.py — D2 TPC 移植: Java→Cangjie 代码生成 (拆分阶段2: 自 port.py 拆出)

机械拆分自 port.py L310-448:
  _java_pkg_to_cj_module/_generate_cj_skeleton/_java_import_to_cj/_java_type_to_cj/
  _java_types_to_cj/_generate_cjpm_toml/_generate_g5_mapping。
下游 `from .port import _java_pkg_to_cj_module` 经壳 re-export 透传 (tests/test_port.py 不改)。
"""
import re

from .io_helpers import save_text
from .utils import timestamp


# ================================================================
#  常量 (拆分阶段2 下沉: 仅 port_codegen 用)
# ================================================================

# 包名 → 模块名 映射规则
_PKG_MODULE_MAP = {
    "java.util": "std::collection",
    "java.io": "std::io",
    "java.lang": "std",
    "java.math": "std::math",
    "java.net": "std::net",
    "java.nio": "std::io",
    "java.security": "std::security",
    "java.text": "std::text",
    "java.time": "std::time",
    "org.json": "thirdparty::json",
    "com.google.gson": "thirdparty::json",
    "com.fasterxml.jackson": "thirdparty::json",
    "org.slf4j": "thirdparty::logging",
    "org.apache": "thirdparty::apache",
}


# ================================================================
#  Java→Cangjie 转换
# ================================================================

def _java_pkg_to_cj_module(package, default_name):
    """Java 包名 → Cangjie 模块名"""
    if not package:
        return default_name.lower()
    parts = package.split(".")
    # com.example.foo → example::foo
    if len(parts) >= 3 and parts[0] in ("com", "org", "net", "io", "app"):
        parts = parts[1:]
    return "::".join(parts)


def _generate_cj_skeleton(class_name, java_content, module, module_name):
    """从 Java 类生成 .cj 文件骨架"""
    lines = [f"// {class_name}.cj — 自动生成, 待实现"]
    lines.append(f"// 源: {module['package']}.{class_name}")
    lines.append(f"// 模块: {module_name}")
    lines.append("")

    # 提取 import 语句
    imports = set()
    if java_content:
        for m in re.finditer(r'^import\s+([a-zA-Z0-9_.*]+)\s*;', java_content, re.MULTILINE):
            imp = m.group(1)
            # 映射到 Cangjie 等效包
            cj_imp = _java_import_to_cj(imp)
            if cj_imp:
                imports.add(f"use {cj_imp}")
        # 类型映射
        has_map = _java_types_to_cj(java_content)

    if imports:
        lines.extend(sorted(imports))
        lines.append("")

    # 提取类签名
    class_sig = "class"
    if java_content:
        cls_m = re.search(r'(?:public\s+)?(?:abstract\s+)?(?:class|interface|enum)\s+(\w+)', java_content)
        if cls_m:
            class_name = cls_m.group(1)  # use original name
            if "interface" in java_content.split(cls_m.group(0))[0] if cls_m.group(0) in java_content else False:
                class_sig = "interface"
            elif "enum" in java_content:
                class_sig = "enum"

    lines.append(f"{class_sig} {class_name} {{")
    lines.append("")
    # 提取方法签名
    methods = []
    if java_content:
        for m in re.finditer(r'(?:public\s+)?(?:static\s+)?(?:final\s+)?(\w+(?:<[^>]+>)?)\s+(\w+)\s*\(', java_content):
            ret_type = _java_type_to_cj(m.group(1))
            method_name = m.group(2)
            if not method_name.startswith("_") and method_name not in ("class", "if", "for", "while"):
                methods.append((method_name, ret_type))

    for method_name, ret_type in methods[:10]:
        lines.append(f"    public func {method_name}(): {ret_type} {{")
        lines.append(f"        // TODO: 实现 {method_name}")
        lines.append(f"        return safeDefault<{ret_type}>()")
        lines.append(f"    }}")
        lines.append("")

    lines.append("}")

    return "\n".join(lines)


def _java_import_to_cj(java_import):
    """Java import → Cangjie use 映射"""
    # 标准库映射
    for java_pkg, cj_pkg in _PKG_MODULE_MAP.items():
        if java_import.startswith(java_pkg):
            return cj_pkg
    # 项目内引用: com.example.foo.Bar → example::foo::Bar
    parts = java_import.split(".")
    if len(parts) >= 3 and parts[0] in ("com", "org", "net", "io"):
        return "::".join(parts[1:])
    return java_import.replace(".", "::")


def _java_type_to_cj(java_type):
    """Java 类型 → Cangjie 类型"""
    type_map = {
        "String": "String",
        "int": "Int64",
        "long": "Int64",
        "double": "Float64",
        "float": "Float32",
        "boolean": "Bool",
        "void": "Void",
        "byte": "Int8",
        "short": "Int16",
        "char": "Rune",
        "Object": "Any",
        "List": "Array",
        "Map": "HashMap",
        "Set": "HashSet",
        "Optional": "Option",
        "Integer": "Int64",
        "Boolean": "Bool",
        "Double": "Float64",
        "Float": "Float32",
        "Long": "Int64",
        "Byte": "Int8",
        "Short": "Int16",
        "Character": "Rune",
    }
    # 去掉泛型参数
    base = re.sub(r'<.*>', '', java_type).strip()
    return type_map.get(base, base)


def _java_types_to_cj(content: str):
    return set()


# ================================================================
#  产物生成 (cjpm.toml / G5_MAPPING.md)
# ================================================================

def _generate_cjpm_toml(cjpm_path, project_name, analysis):
    """生成 cjpm.toml (自动添加 4cj 后缀)"""
    safe_name = project_name if project_name.endswith("4cj") else f"{project_name}4cj"
    lines = [
        "[package]",
        f'  name = "{safe_name}"',
        '  version = "1.0.0"',
        f'  description = "{project_name} — TPC 移植"',
        '  license = "MIT"',
        '  cangjie-version = "1.0.5"',
        "",
        "[dependencies]",
    ]
    # 推断依赖
    deps = set()
    for m in analysis.get("modules", []):
        pkg = m.get("package", "")
        for java_pkg, cj_pkg in _PKG_MODULE_MAP.items():
            if pkg.startswith(java_pkg):
                if cj_pkg not in ("std", "std::collection", "std::io", "std::math", "std::net", "std::text", "std::time"):
                    deps.add(cj_pkg)
    for dep in sorted(deps):
        lines.append(f'  # {dep}')

    save_text(cjpm_path, "\n".join(lines))


def _generate_g5_mapping(g5_path, project_name, entries, analysis):
    """生成 G5 模块映射表"""
    lines = [
        f"# {project_name} G5 模块映射表",
        "",
        f"**生成时间**: {timestamp()}",
        f"**源仓库**: {analysis.get('repo', '')}",
        f"**总模块数**: {analysis.get('total_modules', 0)}",
        f"**总文件数**: {analysis.get('total_files', 0)}",
        f"**已实现**: 0 / {len(entries)}",
        f"**G5 完成率**: 0%",
        "",
        "## 模块映射",
        "",
        "| Java 类 | 包 | Cangjie 模块 | 文件 | 状态 |",
        "|---------|------|-------------|------|------|",
    ]
    for e in entries:
        lines.append(
            f"| {e['class']} | {e['java_package']} | {e['cj_module']} | {e['cj_file']} | ⬚ scaffold |"
        )
    lines += [
        "",
        "## 状态说明",
        "",
        '| 标记 | 含义 |',
        '|------|------|',
        '| ⬚ scaffold | 骨架生成, 待实现 |',
        '| 🔄 实现中 | 部分实现 |',
        '| ✅ 已实现 | 完整移植 |',
        '| 🔗 依赖 | 依赖其他模块 |',
    ]
    save_text(g5_path, "\n".join(lines))
