"""cjc/docgen.py — 仓颉项目文档自动生成

从 Cangjie 源码自动解析 API 并生成设计文档 (doc/design.md) 和
接口说明 (doc/feature_api.md)，消除人工编写缺口。

工作流:
  1. scan_cj_files(src_dir)       — 扫描 .cj 文件并统计
  2. parse_cj_file(filepath)      — 解析单文件提取 public API
  3. generate_feature_api(...)    — 生成 feature_api.md
  4. generate_design_doc(...)     — 生成 design.md
  5. generate_docs(...)           — 一站式入口

CLI: cjc-run.py docgen <project_id> [version]
构建集成: 紧跟 Step4 后自动触发
"""

import os
import re
from typing import Optional, List, Dict, Any

from .config import ARCHIVES_DIR, BUILD_STEPS
from .io_helpers import save_text, load_text, load_yaml
from .utils import print_status, format_step, timestamp
from .registry import _resolve_project_path


# ════════════════════════════════════════════════════════════
#  常量
# ════════════════════════════════════════════════════════════

_DOC_DIR = "doc"
_DESIGN_FILE = "design.md"
_FEATURE_API_FILE = "feature_api.md"

# Cangjie 语法关键词（需避让的类型名）
_CJ_KEYWORDS = frozenset({
    "class", "enum", "interface", "struct", "func", "let", "var",
    "public", "private", "protected", "internal", "static", "operator",
    "import", "package", "use", "from", "match", "case", "if", "else",
    "while", "for", "in", "return", "try", "catch", "throw", "throws",
    "true", "false", "None", "Some", "Ok", "Err", "Option", "Result",
})


# ════════════════════════════════════════════════════════════
#  1. 文件扫描
# ════════════════════════════════════════════════════════════

def scan_cj_files(src_dir: str) -> List[Dict[str, Any]]:
    """递归扫描 src_dir 下所有 .cj 文件，统计行数、路径"""
    files = []
    if not src_dir or not os.path.isdir(src_dir):
        return files
    for root, dirs, names in os.walk(src_dir):
        # 跳过 . 开头的目录和 build/target
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("build", "target", "__pycache__")]
        for name in sorted(names):
            if name.endswith(".cj"):
                fp = os.path.join(root, name)
                rel = os.path.relpath(fp, src_dir)
                lines = _count_lines(fp)
                files.append({
                    "path": fp,
                    "rel_path": rel,
                    "name": name,
                    "lines": lines,
                })
    return files


def _count_lines(fp: str) -> int:
    """统计有效代码行数（剔除纯空行）"""
    try:
        content = load_text(fp)
        non_empty = [l for l in content.splitlines() if l.strip()]
        return len(non_empty)
    except Exception:
        return 0


# ════════════════════════════════════════════════════════════
#  2. Cangjie 源码解析
# ════════════════════════════════════════════════════════════

# 解析状态常量
_ST_NONE = 0       # 不在任何定义中
_ST_CLASS = 1      # 在 class 体中
_ST_ENUM = 2       # 在 enum 体中
_ST_INTERFACE = 3  # 在 interface 体中


ParsedFile = Dict[str, Any]
"""解析结果结构:
{
    "package": str,                  # package 声明
    "imports": list[str],           # import / use 语句
    "types": [                       # 公开类型列表
        {"kind": "class|enum|interface", "name": str,
         "doc": str, "methods": [...]}
    ],
    "functions": [                   # 公开自由函数列表
        {"name": str, "signature": str, "doc": str}
    ],
    "constants": [                   # 公开常量/变量
        {"name": str, "type": str, "value": str}
    ],
}
"""


def parse_cj_file(filepath: str, content: str = "") -> ParsedFile:
    """解析单一 .cj 文件，提取公开 API 信息

    Args:
        filepath: 仅用于错误消息
        content: 文件内容（为空时自动读取）

    Returns:
        ParsedFile dict
    """
    if not content:
        try:
            content = load_text(filepath)
        except Exception:
            return _empty_parse(filepath)

    result: ParsedFile = {
        "package": "",
        "imports": [],
        "types": [],
        "functions": [],
        "constants": [],
    }

    # 去掉块注释 /**/ 和行注释 //
    clean = _strip_comments(content)
    lines = clean.splitlines()

    # 提取 package
    for m in re.finditer(r'^\s*package\s+([a-zA-Z_]\w*(?:\s*\.\s*[a-zA-Z_]\w*)*)\s*$', clean, re.MULTILINE):
        result["package"] = m.group(1).strip()
        break  # 只取第一个 package

    # 提取 import / use
    for m in re.finditer(r'^\s*(?:import|use)\s+(.+?)\s*$', clean, re.MULTILINE):
        result["imports"].append(m.group(1).strip())

    # 按行逐句解析类型和方法
    i = 0
    n = len(lines)
    state = _ST_NONE
    current_type = None   # {"kind": ..., "name": ..., "doc": ..., "methods": [...]}
    brace_depth = 0
    pending_doc = ""

    while i < n:
        line = lines[i]

        # 收集前置注释（以 // 或 doc 注释开始的连续行）
        trimmed = line.strip()

        # ─── 状态：不在类型定义中 ──────────────────────
        if state == _ST_NONE:
            # 检测 public enum / public class / public interface
            type_match = re.match(
                r'^\s*public\s+(enum|class|interface|struct)\s+(\w+)',
                trimmed,
            )
            if type_match:
                kind = type_match.group(1)
                name = type_match.group(2)
                current_type = {
                    "kind": kind,
                    "name": name,
                    "doc": pending_doc,
                    "methods": [],
                    "fields": [],
                }
                if kind == "enum":
                    state = _ST_ENUM
                elif kind == "interface":
                    state = _ST_INTERFACE
                else:
                    state = _ST_CLASS
                brace_depth = _count_braces(trimmed)
                pending_doc = ""
                i += 1
                continue

            # 检测 public func (自由函数)
            func_match = re.match(
                r'^\s*public\s+func\s+(.+)$',
                trimmed,
            )
            if func_match:
                sig = _normalize_signature(func_match.group(1).strip())
                fname = _extract_func_name(sig)
                result["functions"].append({
                    "name": fname,
                    "signature": sig,
                    "doc": pending_doc,
                })
                pending_doc = ""
                i += 1
                continue

            # 检测 public let / public var (常量/变量)
            const_match = re.match(
                r'^\s*public\s+(let|var)\s+(\w+)\s*(?::\s*([^=]+))?\s*(?:=\s*(.+))?\s*$',
                trimmed,
            )
            if const_match:
                cname = const_match.group(2)
                ctype = (const_match.group(3) or "").strip()
                cval = (const_match.group(4) or "").strip().rstrip(";")
                result["constants"].append({
                    "name": cname,
                    "type": ctype,
                    "value": cval,
                    "doc": pending_doc,
                })
                pending_doc = ""
                i += 1
                continue

            # 收集前置注释行
            if trimmed.startswith("//") or trimmed.startswith("/*"):
                comment_line = _extract_comment_text(line)
                if comment_line:
                    if pending_doc:
                        pending_doc += " " + comment_line
                    else:
                        pending_doc = comment_line
            else:
                # 非注释非定义行 → 清空累积 doc
                if trimmed and not trimmed.startswith(("package", "import", "use")):
                    pending_doc = ""
            i += 1
            continue

        # ─── 状态：在 class/enum/interface 体中 ───────
        # 更新花括号深度
        brace_depth += trimmed.count("{") - trimmed.count("}")

        if state == _ST_ENUM:
            # enum 变体: 形如 "| VariantName"
            variant_match = re.match(r'^\s*\|\s*(\w+)', trimmed)
            if variant_match:
                vname = variant_match.group(1)
                current_type["methods"].append({
                    "name": vname,
                    "kind": "variant",
                    "signature": vname,
                    "doc": pending_doc,
                })
                pending_doc = ""
                i += 1
                continue

        # 方法检测（class / interface / enum 内部）
        method_match = re.match(
            r'^\s*public\s+(?:(static)\s+)?(?:operator\s+)?func\s+(.+)$',
            trimmed,
        )
        if method_match:
            is_static = bool(method_match.group(1))
            rest = method_match.group(2).strip()
            sig = _normalize_signature(rest)
            fname = _extract_func_name(sig)
            current_type["methods"].append({
                "name": fname,
                "kind": "static_method" if is_static else "method",
                "signature": sig,
                "doc": pending_doc,
            })
            pending_doc = ""
            i += 1
            continue

        # public var / public let 在类型体中（字段声明）
        field_match = re.match(
            r'^\s*public\s+(var|let)\s+(\w+)\s*(?::\s*([^=]+))?\s*(?:=\s*(.+))?\s*$',
            trimmed,
        )
        if field_match:
            current_type["fields"].append({
                "name": field_match.group(2),
                "type": (field_match.group(3) or "").strip(),
                "doc": pending_doc,
            })
            pending_doc = ""
            i += 1
            continue

        # 收集注释
        if trimmed.startswith("//") or trimmed.startswith("/*"):
            comment_line = _extract_comment_text(line)
            if comment_line:
                if pending_doc:
                    pending_doc += " " + comment_line
                else:
                    pending_doc = comment_line
        else:
            if trimmed:
                pending_doc = ""

        # 退出类型体
        if brace_depth <= 0 and ("}" in trimmed):
            result["types"].append(current_type)
            current_type = None
            state = _ST_NONE
            brace_depth = 0
            pending_doc = ""
        i += 1

    # 文件结束时若还在类型定义中则保存
    if current_type is not None:
        result["types"].append(current_type)

    return result


def _empty_parse(filepath: str) -> ParsedFile:
    return {"package": "", "imports": [], "types": [], "functions": [], "constants": []}


def _strip_comments(content: str) -> str:
    """移除 Cangjie 中的注释（块注释和行注释），保留行号对齐"""
    # 移除块注释 /* ... */
    content = re.sub(r'/\*.*?\*/', '', content, flags=re.DOTALL)
    # 行注释 // ... 替换为空
    lines = []
    for line in content.splitlines():
        # 只移除行注释（不在字符串中的）
        stripped = re.sub(r'//.*$', '', line)
        lines.append(stripped)
    return "\n".join(lines)


def _extract_comment_text(line: str) -> str:
    """从注释行中提取可读文本"""
    # 块注释 /* ... */
    m = re.search(r'/\*(.+?)\*/', line)
    if m:
        return m.group(1).strip()
    # 行注释 //
    m = re.search(r'//\s*(.*)', line)
    if m:
        return m.group(1).strip()
    return ""


def _count_braces(line: str) -> int:
    """统计行中 { - } 的净深度"""
    return line.count("{") - line.count("}")


def _normalize_signature(sig: str) -> str:
    """标准化函数签名为单行形式"""
    # 去掉尾部 "{" 或 ";"
    sig = sig.rstrip("{;").strip()
    # 合并多行为单行（处理换行参数列表）
    sig = " ".join(sig.split())
    return sig


def _extract_func_name(sig: str) -> str:
    """从函数签名提取函数名"""
    # operator func == → operator==
    if sig.startswith("operator"):
        parts = sig.split()
        if len(parts) >= 2:
            return f"operator {parts[-1]}"
    # name(...) or name<...>(...)
    m = re.match(r'^(\w+(?:<[^>]*>)?)\s*\(', sig)
    if m:
        return m.group(1)
    # fallback: first token
    return sig.split()[0] if sig else "?"


# ════════════════════════════════════════════════════════════
#  3. feature_api.md 生成
# ════════════════════════════════════════════════════════════

def generate_feature_api(
    project_name: str,
    src_dir: str,
    parsed_files: Dict[str, ParsedFile],
    version: str = "",
) -> str:
    """生成 doc/feature_api.md 内容

    Args:
        project_name: 项目名称
        src_dir: 源码目录路径（用于相对路径显示）
        parsed_files: {rel_path: ParsedFile} 映射
        version: 版本号（可选）

    Returns:
        Markdown 格式的 API 文档内容
    """
    lines = [f"# {project_name} 接口说明"]
    if version:
        lines.append(f"版本 {version}")
    lines.append("")

    # 确定公共 package
    packages = set()
    for pf in parsed_files.values():
        if pf.get("package"):
            packages.add(pf["package"])
    if packages:
        pkg = next(iter(packages))
        lines.append(f"统一 package `{pkg}`")
        lines.append("")

    # 按文件组织
    for rel_path in sorted(parsed_files.keys()):
        pf = parsed_files[rel_path]
        if not pf["types"] and not pf["functions"] and not pf["constants"]:
            continue

        # 文件名作为二级标题
        file_label = rel_path.replace("\\", "/")
        lines.append(f"## {file_label}")
        lines.append("")

        # 文档注释
        doc = pf.get("doc", "")
        if doc:
            lines.append(f"{doc}")
            lines.append("")

        # 类型定义
        for t in pf["types"]:
            tname = t["name"]
            # 类型文档
            if t.get("doc"):
                lines.append(t["doc"])
                lines.append("")

            if t["kind"] == "enum":
                lines.append(f"### enum {tname}")
                if t["fields"]:
                    f_types = ", ".join(f"{f['name']}: {f['type']}" for f in t["fields"])
                    lines.append(f"枚举值: {f_types}")
                lines.append("")
            elif t["kind"] == "interface":
                lines.append(f"### interface {tname}")
                lines.append("")
            else:
                lines.append(f"### class {tname}")
                lines.append("")

            # 字段
            if t.get("fields"):
                for f in t["fields"]:
                    ftype = f.get("type", "")
                    fdoc = f.get("doc", "")
                    note = f" — {fdoc}" if fdoc else ""
                    if ftype:
                        lines.append(f"- `{f['name']}: {ftype}`{note}")
                    else:
                        lines.append(f"- `{f['name']}`{note}")
                if t["methods"]:
                    lines.append("")

            # 方法/变体
            for m in t["methods"]:
                if m.get("kind") == "variant":
                    lines.append(f"- `{m['signature']}`")
                else:
                    sig = m.get("signature", m["name"])
                    doc = m.get("doc", "")
                    note = f" — {doc}" if doc else ""
                    lines.append(f"- `{sig}`{note}")
            lines.append("")

        # 自由函数
        if pf["functions"]:
            if not any(t["kind"] == "enum" for t in pf["types"]):
                lines.append("### 函数")
                lines.append("")
            for f in pf["functions"]:
                sig = f.get("signature", f["name"])
                doc = f.get("doc", "")
                note = f" — {doc}" if doc else ""
                lines.append(f"- `{sig}`{note}")
            lines.append("")

        # 常量
        if pf["constants"]:
            lines.append("### 常量")
            lines.append("")
            for c in pf["constants"]:
                ctype = f": {c['type']}" if c.get("type") else ""
                cval = f" = {c['value']}" if c.get("value") else ""
                doc = c.get("doc", "")
                note = f" — {doc}" if doc else ""
                lines.append(f"- `{c['name']}{ctype}{cval}`{note}")
            lines.append("")

    return "\n".join(lines)


# ════════════════════════════════════════════════════════════
#  4. design.md 生成
# ════════════════════════════════════════════════════════════

def generate_design_doc(
    project_name: str,
    src_dir: str,
    parsed_files: Dict[str, ParsedFile],
    cj_files: List[Dict[str, Any]],
    manifest: Optional[Dict[str, Any]] = None,
    version: str = "",
) -> str:
    """生成 doc/design.md 内容

    Args:
        project_name: 项目名称
        src_dir: 源码目录路径
        parsed_files: {rel_path: ParsedFile} 映射
        cj_files: scan_cj_files() 输出
        manifest: 可选的 manifest dict（用于提取上游信息）
        version: 版本号

    Returns:
        Markdown 格式的设计文档
    """
    lines = [f"# {project_name} 设计文档"]
    if version:
        lines.append(f"版本 {version}")
    lines.append("")

    # ── 上游信息 ──────────────────────────────────────
    upstream = ""
    upstream_ver = ""
    license_info = ""
    if manifest:
        source = manifest.get("source", {})
        upstream = source.get("upstream", "")
        upstream_ver = source.get("upstream_version", "")
        if not upstream:
            # 从 project manifest 尝试读取
            upstream = manifest.get("repo_url", "")
        license_info = manifest.get("license", "")

    if upstream:
        lines.append("## 上游")
        lines.append(f"- 仓库: {upstream}")
        if upstream_ver:
            lines.append(f"- 版本: {upstream_ver}")
        if license_info:
            lines.append(f"- 许可证: {license_info}")
        lines.append("")

    # ── 模块映射表 ────────────────────────────────────
    lines.append("## 模块映射")
    lines.append("")
    lines.append("| 仓颉文件 | 行数 | 公开类型 | 公开函数 | 说明 |")
    lines.append("|----------|------|----------|----------|------|")

    total_lines = 0
    total_types = 0
    total_funcs = 0

    for cf in cj_files:
        rel = cf["rel_path"].replace("\\", "/")
        flines = cf["lines"]
        pf = parsed_files.get(rel.replace("\\", "/"), {})
        if not pf:
            pf = parsed_files.get(cf["name"], {})

        type_names = ", ".join(t["name"] for t in pf.get("types", []))
        func_count = len(pf.get("functions", [])) + sum(
            len(t.get("methods", [])) for t in pf.get("types", [])
        )
        # 从文件首行注释提取说明
        description = _extract_file_description(cf["path"])

        lines.append(f"| `{rel}` | {flines} | {type_names or '-'} | {func_count} | {description} |")
        total_lines += flines
        total_types += len(pf.get("types", []))
        total_funcs += func_count

    lines.append("")
    lines.append(f"**总计**: {len(cj_files)} 仓颉文件, {total_lines} 行, "
                 f"{total_types} 个公开类型, {total_funcs} 个公开函数")
    lines.append("")

    # ── 架构图 ────────────────────────────────────────
    lines.append("## 架构")
    lines.append("")
    lines.append("```")
    lines.append(".")
    # doc 目录
    lines.append("├── doc/            设计文档与 API 说明")
    # src 目录
    src_label = os.path.basename(os.path.normpath(src_dir)) if src_dir else "src"
    if cj_files:
        lines.append(f"├── {src_label}/            仓颉源码")
        for cf in cj_files:
            rel = cf["rel_path"].replace("\\", "/")
            pf = parsed_files.get(rel.replace("\\", "/"), {})
            if not pf:
                pf = parsed_files.get(cf["name"], {})
            type_names = ", ".join(t["name"] for t in pf.get("types", []))
            extra = f" ({type_names})" if type_names else ""
            lines.append(f"│   ├── {rel}{extra}")
    else:
        lines.append(f"├── {src_label}/            仓颉源码")
    lines.append("└── cjpm.toml        仓颉包管理清单")
    lines.append("```")
    lines.append("")

    # ── 设计要点 ──────────────────────────────────────
    lines.append("## 设计要点")
    lines.append("")
    lines.append("> 本文档由 `docgen` 自动生成。")
    lines.append("> 如需补充设计决策说明，请手动编辑此文件。")
    lines.append("")

    # 文件间依赖推断
    deps = _infer_file_dependencies(parsed_files)
    if deps:
        lines.append("### 文件依赖")
        lines.append("")
        lines.append("| 文件 | 依赖 |")
        lines.append("|------|------|")
        for dep_file, dep_list in sorted(deps.items()):
            if dep_list:
                lines.append(f"| `{dep_file}` | {', '.join(f'`{d}`' for d in sorted(dep_list))} |")
            else:
                lines.append(f"| `{dep_file}` | — |")
        lines.append("")

    return "\n".join(lines)


def _extract_file_description(filepath: str) -> str:
    """从文件前部的注释提取说明（取第一行注释）"""
    try:
        content = load_text(filepath)
        for line in content.splitlines()[:5]:
            m = re.search(r'//\s*(.+?)$', line)
            if m:
                text = m.group(1).strip()
                # 跳过文件头标注如 "cjson4cj-core:..."
                if text and not text.startswith(("cjson4cj", "dashu4cj")):
                    return text[:60]
        return ""
    except Exception:
        return ""


def _infer_file_dependencies(parsed_files: Dict[str, ParsedFile]) -> Dict[str, List[str]]:
    """从 import 语句推断文件间依赖关系"""
    deps = {}
    for rel_path, pf in parsed_files.items():
        refs = set()
        for imp in pf.get("imports", []):
            # 只跟踪同一项目的 use/import（不含 std/第三方）
            if imp.startswith("std") or imp.startswith("thirdparty"):
                continue
            # 尝试匹配文件名
            for other_rel in parsed_files:
                other_name = os.path.splitext(os.path.basename(other_rel))[0]
                if other_name and other_name in imp:
                    refs.add(other_rel)
        deps[rel_path] = sorted(refs)
    return deps


# ════════════════════════════════════════════════════════════
#  5. 一站式入口
# ════════════════════════════════════════════════════════════

def generate_docs(
    project_id: str,
    version: str,
    ver_path: str,
    src_dir: Optional[str] = None,
) -> dict:
    """为项目生成 doc/design.md 和 doc/feature_api.md

    这是一站式入口，同时进行源码解析和文档生成。

    Args:
        project_id: 项目标识
        version: 版本号
        ver_path: 版本目录路径
        src_dir: 源码目录路径（默认从 manifest 读取）

    Returns:
        {"success": bool, "feature_api": str, "design_doc": str,
         "files_parsed": int, "errors": list[str]}
    """
    project_name = project_id.split("/")[-1]
    errors = []

    # 读取 manifest
    manifest_path = os.path.join(ver_path, "manifest.yaml")
    manifest = {}
    if os.path.exists(manifest_path):
        manifest = load_yaml(manifest_path)

    # 确定 src_dir
    if not src_dir:
        src_dir = manifest.get("build_config", {}).get("src_dir") or ver_path
    if src_dir and not os.path.isabs(src_dir):
        src_dir = os.path.join(os.path.dirname(ARCHIVES_DIR), src_dir)

    # 扫描 .cj 文件
    if not src_dir or not os.path.isdir(src_dir):
        # 回退: 在 ver_path 下搜索
        for candidate in [
            os.path.join(ver_path, "src"),
            os.path.join(ver_path, "src", "main", "cangjie"),
            ver_path,
        ]:
            if os.path.isdir(candidate):
                src_dir = candidate
                break
        else:
            errors.append(f"源码目录不存在: {src_dir}")

    cj_files = scan_cj_files(src_dir)
    if not cj_files:
        errors.append(f"未找到 .cj 文件: {src_dir}")
        return {
            "success": False,
            "feature_api": "",
            "design_doc": "",
            "files_parsed": 0,
            "errors": errors,
        }

    # 解析所有 .cj 文件
    parsed_files = {}
    for cf in cj_files:
        rel = cf["rel_path"].replace("\\", "/")
        try:
            pf = parse_cj_file(cf["path"])
            parsed_files[rel] = pf
        except Exception as e:
            errors.append(f"解析失败 {cf['rel_path']}: {e}")

    # 生成 doc/feature_api.md
    feature_api = generate_feature_api(
        project_name, src_dir, parsed_files, version=version,
    )

    # 生成 doc/design.md
    design_doc = generate_design_doc(
        project_name, src_dir, parsed_files, cj_files,
        manifest=manifest, version=version,
    )

    # 写入文件
    doc_dir = os.path.join(ver_path, _DOC_DIR)
    os.makedirs(doc_dir, exist_ok=True)

    api_path = os.path.join(doc_dir, _FEATURE_API_FILE)
    design_path = os.path.join(doc_dir, _DESIGN_FILE)

    save_text(api_path, feature_api)
    save_text(design_path, design_doc)

    return {
        "success": True,
        "feature_api": feature_api,
        "design_doc": design_doc,
        "feature_api_path": api_path,
        "design_doc_path": design_path,
        "files_parsed": len(parsed_files),
        "errors": errors,
    }


# ════════════════════════════════════════════════════════════
#  6. 构建管线集成（可在 Step8 后调用）
# ════════════════════════════════════════════════════════════

def run_docgen_step(ctx: dict) -> dict:
    """构建管线步骤中调用，自动从 ctx 读取上下文

    Args:
        ctx: 构建上下文（含 project_id / version / ver_path / src_dir / manifest）

    Returns:
        generate_docs() 的返回字典
    """
    project_id = ctx.get("project_id", "")
    version = ctx.get("version", "latest")
    ver_path = ctx.get("ver_path", "")
    src_dir = ctx.get("src_dir")

    if not ver_path or not os.path.isdir(ver_path):
        return {"success": False, "errors": ["ver_path 不存在"]}

    return generate_docs(project_id, version, ver_path, src_dir=src_dir)


# ════════════════════════════════════════════════════════════
#  CLI 入口
# ════════════════════════════════════════════════════════════

def cmd_docgen(args: List[str]) -> None:
    """CLI 入口: cjc-run.py docgen <project_id> [version]

    从仓颉源码自动生成 doc/design.md 和 doc/feature_api.md
    """
    if not args:
        print("用法: cjc-run.py docgen <project_id> [version]")
        print("示例: cjc-run.py docgen c/cjson4cj 1.0.0")
        return

    project_id = args[0]
    version = args[1] if len(args) > 1 else "latest"
    project_path = _resolve_project_path(project_id)
    ver_path = os.path.join(project_path, version)

    if version == "latest" and os.path.isdir(project_path):
        # 找到最新版本
        vers = sorted([d for d in os.listdir(project_path)
                       if os.path.isdir(os.path.join(project_path, d))],
                      reverse=True)
        if vers:
            ver_path = os.path.join(project_path, vers[0])
            version = vers[0]

    if not os.path.isdir(ver_path):
        print(f"❌ 版本目录不存在: {ver_path}")
        return

    print(format_step(f"文档生成: {project_id} v{version}"))
    print_status("解析仓颉源码并生成设计文档...", "STEP")

    result = generate_docs(project_id, version, ver_path)
    if result["success"]:
        print_status(f"已解析 {result['files_parsed']} 个 .cj 文件", "OK")
        print_status(f"API 文档: {result.get('feature_api_path', 'doc/feature_api.md')}", "OK")
        print_status(f"设计文档: {result.get('design_doc_path', 'doc/design.md')}", "OK")
        print_status("文档生成完成", "OK")
    else:
        print_status("文档生成失败", "ERROR")
        for e in result["errors"]:
            print(f"   ❌ {e}")
