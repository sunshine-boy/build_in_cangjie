"""cjc/docgen_parse.py — 仓颉源码解析 (拆分自 docgen.py)

拆出自 docgen.py:
  - scan_cj_files / _count_lines
  - parse_cj_file / _empty_parse
  - _strip_comments / _extract_comment_text / _count_braces
  - _normalize_signature / _extract_func_name
"""

import os
import re
from typing import Optional, List, Dict, Any

from .io_helpers import load_text


# 类型别名
ParsedFile = Dict[str, Any]

# 解析状态常量
_ST_NONE = 0
_ST_CLASS = 1
_ST_ENUM = 2
_ST_INTERFACE = 3

# Cangjie 语法关键词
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

def _count_lines(filepath: str) -> int:
    """统计有效代码行数（剔除纯空行）"""
    try:
        content = load_text(filepath)
        non_empty = [l for l in content.splitlines() if l.strip()]
        return len(non_empty)
    except Exception:
        return 0


def scan_cj_files(src_dir: str) -> List[Dict[str, Any]]:
    """递归扫描 src_dir 下所有 .cj 文件"""
    files = []
    if not src_dir or not os.path.isdir(src_dir):
        return files
    for root, dirs, names in os.walk(src_dir):
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("build", "target", "__pycache__")]
        for name in sorted(names):
            if name.endswith(".cj"):
                fp = os.path.join(root, name)
                rel = os.path.relpath(fp, src_dir)
                files.append({
                    "path": fp,
                    "rel_path": rel,
                    "name": name,
                    "lines": _count_lines(fp),
                })
    return files


# ════════════════════════════════════════════════════════════
#  2. 源码解析
# ════════════════════════════════════════════════════════════

def _strip_comments(content: str) -> str:
    """去掉块注释 /* */ 和行注释 //"""
    # 先去掉块注释
    result = re.sub(r'/\*.*?\*/', '', content, flags=re.DOTALL)
    # 再去掉行注释（注意保留 // 在字符串中的情况，简单处理）
    lines = []
    for line in result.split('\n'):
        # 跳过纯注释行，剔除行内注释
        stripped = line.strip()
        if stripped.startswith('//'):
            continue
        # 行内注释（简单处理：找到第一个 // 且不在字符串中）
        in_str = False
        for i, ch in enumerate(line):
            if ch == '"' and (i == 0 or line[i-1] != '\\'):
                in_str = not in_str
            elif ch == '/' and i + 1 < len(line) and line[i+1] == '/' and not in_str:
                line = line[:i]
                break
        lines.append(line)
    return '\n'.join(lines)


def _extract_comment_text(line: str) -> str:
    """从注释行提取纯文本"""
    line = line.strip()
    if line.startswith("//"):
        return line[2:].strip()
    if line.startswith("/*") and line.endswith("*/"):
        return line[2:-2].strip()
    if line.startswith("/*"):
        return line[2:].strip()
    if line.endswith("*/"):
        return line[:-2].strip()
    return ""


def _count_braces(line: str) -> int:
    """统计行中花括号的深度变化"""
    return line.count("{") - line.count("}")


def _normalize_signature(sig: str) -> str:
    """规范化函数签名（去除多余空格等）"""
    sig = re.sub(r'\s+', ' ', sig).strip()
    return sig


def _extract_func_name(sig: str) -> str:
    """从签名中提取函数名：'funcName(...' -> 'funcName'"""
    m = re.match(r'(\w+(?:\.\w+)*)\s*[\(<]', sig)
    if m:
        return m.group(1)
    # 尝试泛型前: 'funcName<T>'
    m = re.match(r'^(\w+)', sig)
    return m.group(1) if m else sig


def _empty_parse(filepath: str) -> ParsedFile:
    """返回空的解析结果"""
    return {
        "package": "",
        "imports": [],
        "types": [],
        "functions": [],
        "constants": [],
    }


def parse_cj_file(filepath: str, content: str = "") -> ParsedFile:
    """解析单一 .cj 文件，提取公开 API 信息"""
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

    clean = _strip_comments(content)
    lines = clean.splitlines()

    # 提取 package
    for m in re.finditer(r'^\s*package\s+([a-zA-Z_]\w*(?:\s*\.\s*[a-zA-Z_]\w*)*)\s*$', clean, re.MULTILINE):
        result["package"] = m.group(1).strip()
        break

    # 提取 import / use
    for m in re.finditer(r'^\s*(?:import|use)\s+(.+?)\s*$', clean, re.MULTILINE):
        result["imports"].append(m.group(1).strip())

    # 按行逐句解析
    i = 0
    n = len(lines)
    state = _ST_NONE
    current_type = None
    brace_depth = 0
    pending_doc = ""

    while i < n:
        line = lines[i]
        trimmed = line.strip()

        if state == _ST_NONE:
            type_match = re.match(
                r'^\s*public\s+(enum|class|interface|struct)\s+(\w+)', trimmed)
            if type_match:
                kind = type_match.group(1)
                name = type_match.group(2)
                current_type = {"kind": kind, "name": name, "doc": pending_doc, "methods": [], "fields": []}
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

            func_match = re.match(r'^\s*public\s+func\s+(.+)$', trimmed)
            if func_match:
                sig = _normalize_signature(func_match.group(1).strip())
                fname = _extract_func_name(sig)
                result["functions"].append({"name": fname, "signature": sig, "doc": pending_doc})
                pending_doc = ""
                i += 1
                continue

            const_match = re.match(
                r'^\s*public\s+(let|var)\s+(\w+)\s*(?::\s*([^=]+))?\s*(?:=\s*(.+))?\s*$', trimmed)
            if const_match:
                result["constants"].append({
                    "name": const_match.group(2),
                    "type": (const_match.group(3) or "").strip(),
                    "value": (const_match.group(4) or "").strip().rstrip(";"),
                    "doc": pending_doc,
                })
                pending_doc = ""
                i += 1
                continue

            if trimmed.startswith("//") or trimmed.startswith("/*"):
                comment_line = _extract_comment_text(line)
                if comment_line:
                    pending_doc = (pending_doc + " " + comment_line) if pending_doc else comment_line
            else:
                if trimmed and not trimmed.startswith(("package", "import", "use")):
                    pending_doc = ""
            i += 1
            continue

        # 在类型体中
        brace_depth += trimmed.count("{") - trimmed.count("}")

        if state == _ST_ENUM:
            variant_match = re.match(r'^\s*\|\s*(\w+)', trimmed)
            if variant_match:
                current_type["methods"].append({
                    "name": variant_match.group(1), "kind": "variant",
                    "signature": variant_match.group(1), "doc": pending_doc,
                })
                pending_doc = ""
                i += 1
                continue

        method_match = re.match(r'^\s*public\s+(?:(static)\s+)?(?:operator\s+)?func\s+(.+)$', trimmed)
        if method_match:
            sig = _normalize_signature(method_match.group(2).strip())
            fname = _extract_func_name(sig)
            current_type["methods"].append({
                "name": fname,
                "kind": "static_method" if method_match.group(1) else "method",
                "signature": sig, "doc": pending_doc,
            })
            pending_doc = ""
            i += 1
            continue

        field_match = re.match(r'^\s*public\s+(var|let)\s+(\w+)\s*(?::\s*([^=]+))?\s*(?:=\s*(.+))?\s*$', trimmed)
        if field_match:
            current_type["fields"].append({
                "name": field_match.group(2),
                "type": (field_match.group(3) or "").strip(), "doc": pending_doc,
            })
            pending_doc = ""
            i += 1
            continue

        if trimmed.startswith("//") or trimmed.startswith("/*"):
            comment_line = _extract_comment_text(line)
            if comment_line:
                pending_doc = (pending_doc + " " + comment_line) if pending_doc else comment_line
        else:
            if trimmed:
                pending_doc = ""

        if brace_depth <= 0 and ("}" in trimmed):
            result["types"].append(current_type)
            current_type = None
            state = _ST_NONE
            brace_depth = 0
            pending_doc = ""
        i += 1

    if current_type is not None:
        result["types"].append(current_type)

    return result