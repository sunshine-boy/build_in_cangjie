"""cjc/docgen_render.py — 文档生成渲染 (拆分自 docgen.py)

拆出自 docgen.py:
  - generate_feature_api
  - generate_design_doc
  - _extract_file_description
  - _infer_file_dependencies
"""

import os
import re
from typing import Optional, List, Dict, Any

from .docgen_parse import ParsedFile, _CJ_KEYWORDS


def generate_feature_api(
    project_name: str,
    src_dir: str,
    parsed_files: Dict[str, ParsedFile],
    version: str = "",
) -> str:
    """生成 doc/feature_api.md 内容"""
    lines = [f"# {project_name} 接口说明"]
    if version:
        lines.append(f"版本 {version}")
    lines.append("")

    packages = set()
    for pf in parsed_files.values():
        if pf.get("package"):
            packages.add(pf["package"])
    if packages:
        pkg = next(iter(packages))
        lines.append(f"统一 package `{pkg}`")
        lines.append("")

    for rel_path in sorted(parsed_files.keys()):
        pf = parsed_files[rel_path]
        if not pf["types"] and not pf["functions"] and not pf["constants"]:
            continue

        file_label = rel_path.replace("\\", "/")
        lines.append(f"## {file_label}")
        lines.append("")

        doc = pf.get("doc", "")
        if doc:
            lines.append(f"{doc}")
            lines.append("")

        for t in pf["types"]:
            tname = t["name"]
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

            for m in t["methods"]:
                if m.get("kind") == "variant":
                    lines.append(f"- `{m['signature']}`")
                else:
                    sig = m.get("signature", m["name"])
                    doc = m.get("doc", "")
                    note = f" — {doc}" if doc else ""
                    lines.append(f"- `{sig}`{note}")
            lines.append("")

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


def _extract_file_description(filepath: str) -> str:
    """从文件顶部注释提取描述"""
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            first_lines = []
            for line in f:
                stripped = line.strip()
                if stripped.startswith("//"):
                    first_lines.append(stripped[2:].strip())
                elif stripped.startswith("/*"):
                    first_lines.append(stripped[2:].strip())
                    break
                elif first_lines and not stripped:
                    break
                elif first_lines and not stripped.startswith(("//", "/*", "*")):
                    break
                elif not first_lines:
                    continue
            return " ".join(first_lines).strip()
    except Exception:
        return ""


def _infer_file_dependencies(filepath: str, all_files: List[str]) -> List[str]:
    """从 import 语句推断文件间依赖"""
    deps = []
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
        for m in re.finditer(r'^\s*(?:import|use)\s+([a-zA-Z_]\S*)', content, re.MULTILINE):
            imp = m.group(1).strip()
            # 跳过 std 库
            if imp.startswith("std.") or imp.startswith("ohos."):
                continue
            # 尝试匹配其他 .cj 文件
            imp_file = imp.replace(".", "/") + ".cj"
            if imp_file in all_files:
                if imp_file not in deps:
                    deps.append(imp_file)
    except Exception:
        pass
    return deps


def generate_design_doc(
    project_name: str,
    src_dir: str,
    parsed_files: Dict[str, ParsedFile],
    cj_files: List[Dict[str, Any]],
    manifest: Optional[Dict] = None,
    version: str = "",
) -> str:
    """生成 doc/design.md 内容"""
    if manifest is None:
        manifest = {}

    lines = [f"# {project_name} 设计文档"]
    if version:
        lines.append(f"版本 {version}")
    lines.append("")

    # 上游信息
    upstream = manifest.get("source", {}).get("upstream", "")
    if upstream:
        lines.append("## 上游")
        lines.append(f"- 仓库: {upstream}")
        ver = manifest.get("source", {}).get("version", "")
        if ver:
            lines.append(f"- 版本: {ver}")
        lines.append("")

    # 模块映射表
    lines.append("## 模块映射")
    lines.append("")
    lines.append("| 仓颉文件 | 行数 | 公开类型 | 公开函数 | 说明 |")
    lines.append("|----------|------|----------|----------|------|")
    total_lines = 0
    total_types = 0
    total_funcs = 0
    for cf in cj_files:
        rel = cf["rel_path"].replace("\\", "/")
        pf = parsed_files.get(rel, {})
        types_count = len(pf.get("types", []))
        funcs_count = len(pf.get("functions", []))
        desc = _extract_file_description(cf["path"])
        short_desc = desc[:40] if desc else ""
        for t in pf.get("types", []):
            funcs_count += len(t.get("methods", []))
        lines.append(f"| `{rel}` | {cf['lines']} | {types_count} | {funcs_count} | {short_desc} |")
        total_lines += cf["lines"]
        total_types += types_count
        total_funcs += funcs_count

    lines.append(f"| **总计** | {total_lines} | {total_types} | {total_funcs} | |")
    lines.append("")

    # 架构
    lines.append("## 架构")
    lines.append("")
    lines.append("```")
    lines.append(f"{project_name}/")
    lines.append(f"├── doc/           设计文档与 API 说明")
    lines.append(f"├── src/           仓颉源码")
    if cj_files:
        for cf in cj_files[:15]:
            rel = cf["rel_path"].replace("\\", "/")
            lines.append(f"│   ├── {rel}")
    lines.append("└── cjpm.toml      仓颉包管理清单")
    lines.append("```")
    lines.append("")

    # 设计要点
    lines.append("## 设计要点")
    lines.append("")
    lines.append("> 本文档由 `docgen` 自动生成。")
    lines.append("> 如需补充设计决策说明，请手动编辑此文件。")
    lines.append("")

    # 文件依赖
    all_rel = [cf["rel_path"].replace("\\", "/") for cf in cj_files]
    lines.append("### 文件依赖")
    lines.append("")
    lines.append("| 文件 | 依赖 |")
    lines.append("|------|------|")
    for cf in cj_files:
        rel = cf["rel_path"].replace("\\", "/")
        deps = _infer_file_dependencies(cf["path"], all_rel)
        deps_str = ", ".join(deps) if deps else "—"
        lines.append(f"| `{rel}` | {deps_str} |")
    lines.append("")

    return "\n".join(lines)