"""
cjc/port.py — D2 TPC 移植自动化
==================================
自动分析上游 Java/Kotlin 项目结构, 生成 Cangjie 移植脚手架。

功能:
  - port analyze <repo>      分析远程仓库的模块结构
  - port scaffold <project>  从分析结果生成 .cj 框架文件
  - port plan <project>      生成 G5 映射表 + TODO 清单
  - port list                列出 TPC 待移植库

工作流:
  1. port analyze <git-url>        → 克隆 + 扫描 Java/Kotlin 模块
  2. port scaffold <project>        → 生成 .cj 骨架 + cjpm.toml
  3. cjc-run.py build <project>    → 编译验证
  4. cjc-run.py verify-build <project>  → G5 检查迁移进度
"""

import os
import sys
import re
import json
from datetime import datetime
from collections import defaultdict

from .config import ARCHIVES_DIR, TEMPLATES_DIR
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import load_text, save_text
from .cmd import run_cmd


# ================================================================
#  常量
# ================================================================

_PORTS_DIR = os.path.join(ARCHIVES_DIR, "_port_analysis")

# Java/Kotlin 文件扩展名
_JAVA_EXT = (".java", ".kt", ".kts")
_CJ_EXT = (".cj", ".cangjie")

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
#  1. 分析远程仓库结构
# ================================================================

def analyze_repo(repo_url, output_dir=None):
    """克隆远程仓库并分析 Java/Kotlin 模块结构

    返回:
        dict: {
            "repo": "https://...",
            "modules": [
                {
                    "name": "core",
                    "path": "core/src/main/java",
                    "files": ["Foo.java", "Bar.kt"],
                    "package": "com.example.core",
                    "class_count": 5,
                    "has_tests": True,
                }
            ],
            "total_files": 42,
            "total_modules": 3,
        }
    """
    if not output_dir:
        repo_name = repo_url.rstrip("/").split("/")[-1].replace(".git", "")
        output_dir = os.path.join(_PORTS_DIR, repo_name)

    if os.path.exists(output_dir):
        print_status(f"分析目录已存在: {output_dir}", "INFO")
    else:
        print_status(f"克隆仓库: {repo_url}", "STEP")
        result = run_cmd(["git", "clone", "--depth", "1", repo_url, output_dir], timeout=120)
        if not result["success"]:
            print_status(f"克隆失败: {result['stderr'][:200]}", "ERROR")
            return None

    print_status(f"分析模块结构: {output_dir}", "STEP")

    modules = []
    total_files = 0
    seen = set()

    for root, dirs, files in os.walk(output_dir):
        # 跳过 .git, target, build
        dirs[:] = [d for d in dirs if not d.startswith('.') and d not in ('target', 'build', 'node_modules', '__pycache__')]

        java_files = [f for f in files if f.endswith(_JAVA_EXT)]
        if not java_files:
            continue

        # 推断模块名
        rel_path = os.path.relpath(root, output_dir)
        path_parts = rel_path.split(os.sep)
        module_name = "main"
        for i, part in enumerate(path_parts):
            if part in ("src",):
                # src/main/java/com/example/foo → 向上取模块名
                if i + 1 < len(path_parts) and path_parts[i + 1] in ("main", "test"):
                    module_name = path_parts[i - 1] if i > 0 else "main"
                break
        if rel_path == ".":
            module_name = "root"

        # 推断包名
        package = _infer_package(root, java_files)

        # 去重
        key = f"{module_name}:{rel_path}"
        if key in seen:
            continue
        seen.add(key)

        module = {
            "name": module_name,
            "path": rel_path,
            "files": java_files,
            "file_count": len(java_files),
            "class_count": _count_classes(root, java_files),
            "package": package,
            "has_tests": "test" in rel_path or any("test" in f.lower() for f in java_files),
            "is_test": "test" in rel_path,
        }
        modules.append(module)
        total_files += len(java_files)

    # 保存分析结果
    result = {
        "repo": repo_url,
        "analyzed_at": timestamp(),
        "total_files": total_files,
        "total_modules": len(modules),
        "modules": modules,
    }

    report_path = os.path.join(_PORTS_DIR, f"_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
    save_text(report_path, json.dumps(result, ensure_ascii=False, indent=2))

    _print_analysis(result)

    return result


def _infer_package(root, java_files):
    """从 Java 文件的 package 语句推断包名"""
    for f in java_files[:5]:
        try:
            content = open(os.path.join(root, f), 'r', encoding='utf-8').read()
            m = re.search(r'^package\s+([a-zA-Z0-9_.]+)\s*;', content, re.MULTILINE)
            if m:
                return m.group(1)
        except (UnicodeDecodeError, OSError) as e:
            log_json("port_warn", {"action": "infer_package", "file": f, "error": str(e)})
            continue
    return ""


def _count_classes(root, java_files):
    """统计 Java 文件中的 class 定义数"""
    count = 0
    for f in java_files[:20]:
        try:
            content = open(os.path.join(root, f), 'r', encoding='utf-8').read()
            count += len(re.findall(r'(?:public\s+)?(?:class|interface|enum)\s+\w+', content))
        except (UnicodeDecodeError, OSError) as e:
            log_json("port_warn", {"action": "count_classes", "file": f, "error": str(e)})
            count += 1
    return max(count, len(java_files))


def _print_analysis(result):
    """打印分析结果"""
    print(f"\n  📦 仓库分析报告")
    print(f"  {'─' * 50}")
    print(f"  URL:  {result['repo']}")
    print(f"  文件: {result['total_files']} 个 Java/Kotlin 文件")
    print(f"  模块: {result['total_modules']} 个\n")

    for m in result["modules"]:
        test_tag = " 🧪" if m["has_tests"] else ""
        print(f"  [{m['name']}]{test_tag}")
        print(f"    路径:    {m['path']}")
        print(f"    包:      {m['package']}")
        print(f"    类:      {m['class_count']} 个")
        print(f"    文件数:  {m['file_count']}")
        # 前 5 个文件
        for f in m["files"][:5]:
            print(f"      · {f}")
        if len(m["files"]) > 5:
            print(f"      · ... (+{len(m['files']) - 5})")
        print()


# ================================================================
#  2. 生成 Cangjie 脚手架
# ================================================================

def generate_scaffold(project_id, analysis, output_dir=None):
    """从分析结果生成移植脚手架

    为每个模块生成:
      - 对应的 .cj 文件骨架
      - cjpm.toml (含模块依赖)
      - G5 映射表

    参数:
        project_id: 目标项目 ID (如 example/myjson4cj)
        analysis: analyze_repo() 返回的分析结果
        output_dir: 输出目录 (默认 archives/{project_id}/{version}/src)
    """
    if not analysis or not analysis.get("modules"):
        print_status("无分析数据, 请先运行 port analyze", "ERROR")
        return

    project_name = project_id.split("/")[-1]
    version = "1.0.0"

    # 确定输出目录
    if not output_dir:
        from .registry import _resolve_project_path
        proj_path = _resolve_project_path(project_id)
        ver_path = os.path.join(proj_path, version)
        output_dir = os.path.join(ver_path, "src")
        os.makedirs(ver_path, exist_ok=True)
        for d in ["patches", "packaging", "reports"]:
            os.makedirs(os.path.join(ver_path, d), exist_ok=True)

    os.makedirs(output_dir, exist_ok=True)
    print(format_step(f"生成移植脚手架: {project_id}"))

    cj_files = []
    g5_entries = []

    for module in analysis["modules"]:
        if module.get("is_test"):
            continue  # 测试文件单独处理

        # 模块名: 包名 → Cangjie 模块名
        module_name = _java_pkg_to_cj_module(module["package"], module["name"])
        cj_path = os.path.join(output_dir, *module_name.split("::"))

        # 为每个类生成 .cj 文件
        for java_file in module["files"][:30]:  # 限制每模块最多 30 个类
            class_name = java_file.replace(_JAVA_EXT[0], "").replace(_JAVA_EXT[1], "")
            if not class_name:
                continue

            cj_file = os.path.join(cj_path, f"{class_name}.cj")
            os.makedirs(os.path.dirname(cj_file), exist_ok=True)

            # 分析 Java 源码提取类型信息
            java_content = ""
            java_fp = os.path.join(analysis.get("_clone_dir", ""), module["path"], java_file)
            if os.path.exists(java_fp):
                java_content = load_text(java_fp)

            # 生成 .cj 骨架
            skeleton = _generate_cj_skeleton(class_name, java_content, module, module_name)
            save_text(cj_file, skeleton)
            cj_files.append(cj_file)

            # G5 映射条目
            g5_entries.append({
                "class": class_name,
                "java_file": java_file,
                "java_package": module["package"],
                "cj_module": f"{module_name}::{class_name}",
                "cj_file": os.path.relpath(cj_file, output_dir),
                "status": "scaffold",
            })

    # 生成 cjpm.toml
    cjpm_path = os.path.join(os.path.dirname(output_dir), "cjpm.toml")
    _generate_cjpm_toml(cjpm_path, project_name, analysis)

    # 生成 G5 映射表
    g5_path = os.path.join(os.path.dirname(output_dir), "G5_MAPPING.md")
    _generate_g5_mapping(g5_path, project_name, g5_entries, analysis)

    print_status(f"已生成 {len(cj_files)} 个 .cj 文件", "OK")
    print_status(f"G5 映射表: {g5_path}", "OK")
    print_status(f"cjpm.toml: {cjpm_path}", "OK")
    print(f"\n  📋 移植进度: 0/{len(g5_entries)} 类已实现 (G5: 0%)")
    print(f"  🚀 开始移植: cjc-run.py build {project_id}")
    print(f"  📊 检查进度: cjc-run.py verify-build {project_id}")

    return len(cj_files)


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
        lines.append(f"    // func {method_name}(): {ret_type}")
        lines.append(f"    // TODO: 实现 {method_name}")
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


def _java_types_to_cj(content):
    return set()


def _generate_cjpm_toml(cjpm_path, project_name, analysis):
    """生成 cjpm.toml"""
    lines = [
        "[package]",
        f'  name = "{project_name}"',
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


# ================================================================
#  3. 清单与状态
# ================================================================

def list_ports():
    """列出所有待移植/已移植项目"""
    ports = []

    # 扫描 archives/ 下的项目
    if os.path.isdir(ARCHIVES_DIR):
        for ns in sorted(os.listdir(ARCHIVES_DIR)):
            ns_path = os.path.join(ARCHIVES_DIR, ns)
            if not os.path.isdir(ns_path) or ns.startswith(".") or ns == "standard":
                continue
            for proj in sorted(os.listdir(ns_path)):
                proj_path = os.path.join(ns_path, proj)
                if not os.path.isdir(proj_path):
                    continue
                # 检查是否有 G5_MAPPING
                has_mapping = False
                for ver in os.listdir(proj_path):
                    ver_path = os.path.join(proj_path, ver)
                    if os.path.isdir(ver_path) and os.path.exists(os.path.join(ver_path, "G5_MAPPING.md")):
                        has_mapping = True
                        break
                ports.append({
                    "id": f"{ns}/{proj}",
                    "has_mapping": has_mapping,
                })

    # 扫描 _port_analysis 下的待分析项目
    if os.path.isdir(_PORTS_DIR):
        for fn in os.listdir(_PORTS_DIR):
            if fn.startswith("_analysis_") or fn.startswith("."):
                continue
            if os.path.isdir(os.path.join(_PORTS_DIR, fn)):
                if not any(p["id"].endswith(fn) for p in ports):
                    ports.append({
                        "id": fn,
                        "has_mapping": False,
                        "pending_analysis": True,
                    })

    return ports


# ================================================================
#  CLI
# ================================================================

def cmd_port(args):
    """CLI 入口: cjc-run.py port analyze|scaffold|plan|list

    用法:
      cjc-run.py port analyze <git-url>        分析远程仓库结构
      cjc-run.py port scaffold <project> [version]  从分析生成移植脚手架
      cjc-run.py port plan <project> [version]  生成 G5 映射表 + TODO
      cjc-run.py port list                      列出所有移植项目
    """
    if not args:
        print("用法: cjc-run.py port analyze|scaffold|plan|list")
        print()
        print("  port analyze <git-url>          分析 Java/Kotlin 仓库结构")
        print("  port scaffold <project>          生成 .cj 脚手架文件")
        print("  port plan <project>              生成 G5 映射表 + TODO 清单")
        print("  port list                        列出移植项目")
        print()
        print("示例:")
        print("  cjc-run.py port analyze https://github.com/FasterXML/jackson-core")
        print("  cjc-run.py port scaffold example/jackson4cj")
        print("  cjc-run.py port plan example/jackson4cj")
        sys.exit(1)

    subcmd = args[0]

    if subcmd == "analyze":
        if len(args) < 2:
            print("用法: cjc-run.py port analyze <git-url>")
            return
        analyze_repo(args[1])

    elif subcmd == "scaffold":
        if len(args) < 2:
            print("用法: cjc-run.py port scaffold <project> [version]")
            return
        project_id = args[1]
        # 查找最近的分析结果
        analysis = _find_latest_analysis(project_id)
        if analysis:
            generate_scaffold(project_id, analysis)
        else:
            print_status(f"未找到分析数据, 请先运行 port analyze", "ERROR")

    elif subcmd == "plan":
        if len(args) < 2:
            print("用法: cjc-run.py port plan <project> [version]")
            return
        project_id = args[1]
        # 重新生成 G5 映射表
        analysis = _find_latest_analysis(project_id)
        if analysis:
            generate_scaffold(project_id, analysis)
            print_status(f"G5 映射表已生成/更新", "OK")

    elif subcmd == "list":
        _cmd_port_list()

    else:
        print(f"未知子命令: {subcmd}")


def _find_latest_analysis(project_id):
    """查找与项目名相关的最近分析结果"""
    project_name = project_id.split("/")[-1]
    # 从项目名推断仓库名
    repo_names = [
        project_name.replace("4cj", ""),
        project_name,
    ]

    # 扫描 _PORTS_DIR 下的分析结果
    if not os.path.isdir(_PORTS_DIR):
        return None

    for fn in sorted(os.listdir(_PORTS_DIR), reverse=True):
        if fn.startswith("_analysis_"):
            try:
                data = json.loads(load_text(os.path.join(_PORTS_DIR, fn)))
                if data.get("repo"):
                    repo_name = data["repo"].rstrip("/").split("/")[-1].replace(".git", "")
                    if any(r in repo_name for r in repo_names):
                        return data
            except (json.JSONDecodeError, OSError, KeyError) as e:
                log_json("port_warn", {"action": "find_existing_analysis", "file": fn, "error": str(e)})
                continue

    # 找不到: 尝试用最后一个分析结果
    analysis_files = sorted([f for f in os.listdir(_PORTS_DIR) if f.startswith("_analysis_")], reverse=True)
    if analysis_files:
        try:
            return json.loads(load_text(os.path.join(_PORTS_DIR, analysis_files[0])))
        except (OSError, ValueError) as e:
            log_json("port_warn", {"action": "load_analysis_cache", "file": analysis_files[0], "error": str(e)})

    return None


def _cmd_port_list():
    """列出移植项目"""
    ports = list_ports()
    if not ports:
        print_status("无移植项目", "INFO")
        print("  使用 cjc-run.py port analyze <git-url> 开始")
        return

    print(format_step(f"TPC 移植项目 ({len(ports)} 个)"))
    print()
    for p in ports:
        tag = " ✅ 有 G5 映射" if p.get("has_mapping") else " ⬚ 待分析" if p.get("pending_analysis") else " 📋 待映射"
        print(f"  {p['id']}{tag}")
    print()
    print(f"  分析:   cjc-run.py port analyze <git-url>")
    print(f"  脚手架: cjc-run.py port scaffold <project>")
    print(f"  映射:   cjc-run.py port plan <project>")
