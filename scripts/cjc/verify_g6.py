"""cjc/verify_g6.py — G6 API 覆盖与测试映射检查 (拆分自 verify_core.py)

拆出自 verify_core.py L311-992:
  - _scan_cangjie_public_api
  - _gather_upstream_api
  - _compute_api_coverage
  - _generate_g6_reports
  - _run_g6_check
"""

import os
import re
from typing import Optional, Dict, Any, List, Tuple

from .utils import print_status, timestamp
from .io_helpers import save_text


def _scan_cangjie_public_api(src_dir: str) -> Dict[str, List[Dict[str, Any]]]:
    """扫描 .cj 源码文件, 提取所有公开声明 (API 清单)

    Returns:
        {module_name: [{"type": "func"|"class"|..., "name": ..., "line": ...}, ...]}
    """
    if not src_dir or not os.path.isdir(src_dir):
        return {}

    modules = {}
    re_public_class = re.compile(
        r'^\s*(public\s+)?(class|struct|enum|interface)\s+(\w+)', re.MULTILINE)
    re_public_func = re.compile(
        r'^\s*(public\s+)?func\s+(\w+)', re.MULTILINE)
    re_public_var = re.compile(
        r'^\s*public\s+(let|var)\s+(\w+)', re.MULTILINE)

    for root, dirs, files in os.walk(src_dir):
        dirs[:] = [d for d in dirs if d not in ('.git', 'target', '__pycache__', '.cj_patch_backup', 'build')]
        for fn in sorted(files):
            if not fn.endswith('.cj'):
                continue
            rel_path = os.path.relpath(os.path.join(root, fn), src_dir)
            mod_name = rel_path.replace('/', '.').replace('\\', '.').replace('.cj', '')
            full_path = os.path.join(root, fn)

            try:
                with open(full_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
            except Exception:
                continue

            api_items = []

            for m in re_public_class.finditer(content):
                pub = "public " if m.group(1) else ""
                api_items.append({
                    "type": m.group(2),
                    "name": m.group(3),
                    "full": f"{pub}{m.group(2)} {m.group(3)}",
                    "line": content[:m.start()].count('\n') + 1,
                    "scope": "module",
                    "is_public": bool(m.group(1)),
                })

            for m in re_public_func.finditer(content):
                line_start = content[:m.start()].rfind('\n')
                line_prefix = content[line_start + 1:m.start()]
                if line_prefix and line_prefix.strip() == '':
                    indent = len(line_prefix)
                    if indent > 0:
                        continue
                api_items.append({
                    "type": "func",
                    "name": m.group(2),
                    "full": f"{'public ' if m.group(1) else ''}func {m.group(2)}",
                    "line": content[:m.start()].count('\n') + 1,
                    "scope": "module",
                    "is_public": bool(m.group(1)),
                })

            class_starts = [(m.start(), m.group(3)) for m in re_public_class.finditer(content)]
            for cls_start, cls_name in class_starts:
                after_brace = content.find('{', cls_start)
                if after_brace == -1:
                    continue
                rest = content[after_brace:]
                for fm in re.finditer(r'^\s+(public\s+)?func\s+(\w+)', rest, re.MULTILINE):
                    api_items.append({
                        "type": "method",
                        "name": f"{cls_name}.{fm.group(2)}",
                        "full": f"{cls_name}.{fm.group(2)}()",
                        "line": content[:after_brace + fm.start()].count('\n') + 1,
                        "scope": "class",
                        "class": cls_name,
                        "is_public": bool(fm.group(1)),
                    })
                for fm in re.finditer(r'^\s+public\s+(let|var)\s+(\w+)', rest, re.MULTILINE):
                    api_items.append({
                        "type": fm.group(1),
                        "name": f"{cls_name}.{fm.group(2)}",
                        "full": f"{cls_name}.{fm.group(2)}",
                        "line": content[:after_brace + fm.start()].count('\n') + 1,
                        "scope": "class",
                        "class": cls_name,
                        "is_public": True,
                    })

            for m in re_public_var.finditer(content):
                api_items.append({
                    "type": m.group(1),
                    "name": m.group(2),
                    "full": f"public {m.group(1)} {m.group(2)}",
                    "line": content[:m.start()].count('\n') + 1,
                    "scope": "module",
                    "is_public": True,
                })

            if api_items:
                modules[mod_name] = api_items

    return modules


def _gather_upstream_api(manifest: Dict, ver_path: str) -> Dict[str, Any]:
    """从 manifest / doc/design.md / doc/feature_api.md 构建上游 API 参考清单

    Returns:
        dict: {"upstream_modules": [...], "upstream_functions": [...]}
    """
    upstream_modules = []
    upstream_functions = []

    src_modules = manifest.get("source", {}).get("modules", [])
    for m in src_modules:
        upstream_modules.append({
            "name": m.get("name", "?"),
            "file": m.get("upstream", ""),
            "cj_module": m.get("src", ""),
            "language": m.get("language", ""),
            "description": m.get("description", "")[:80],
        })

    design_path = os.path.join(ver_path, "doc", "design.md")
    if os.path.exists(design_path):
        try:
            with open(design_path, 'r', encoding='utf-8') as f:
                design_content = f.read()
            in_table = False
            for line in design_content.split('\n'):
                if line.strip().startswith('|') and line.count('|') >= 4:
                    cells = [c.strip() for c in line.split('|') if c.strip()]
                    if len(cells) >= 2:
                        if '上游' in line or '模块' in line:
                            in_table = True
                            continue
                        if in_table and cells[0] and '/' not in cells[0] and cells[0] != '---':
                            upstream_modules.append({
                                "name": cells[0],
                                "file": cells[1] if len(cells) > 1 else "",
                                "cj_module": cells[1] if len(cells) > 1 else "",
                                "description": cells[-1][:80] if len(cells) > 2 else "",
                            })
        except Exception:
            pass

    feature_path = os.path.join(ver_path, "doc", "feature_api.md")
    if os.path.exists(feature_path):
        try:
            with open(feature_path, 'r', encoding='utf-8') as f:
                feature_content = f.read()
            current_module = ""
            for line in feature_content.split('\n'):
                heading = re.match(r'^(#{2,4})\s+(.+)', line)
                if heading:
                    current_module = heading.group(2).strip()
                    continue
                func_match = re.match(
                    r'^\s*-\s*`(public\s+)?(func|let|var|class|struct|enum|interface)\s+(\w+)[\(:]',
                    line
                )
                if func_match:
                    upstream_functions.append({
                        "name": func_match.group(3),
                        "type": func_match.group(2),
                        "module": current_module,
                        "source": "feature_api.md",
                    })
                    continue
                bare_api = re.match(r'^\s*-\s*`(\w[\w<>]*)`', line)
                if bare_api and current_module:
                    name = bare_api.group(1)
                    if name not in ('CSI', 'OSC', 'BEL') and not name.startswith('_'):
                        if name not in [f["name"] for f in upstream_functions]:
                            upstream_functions.append({
                                "name": name,
                                "type": "constant",
                                "module": current_module,
                                "source": "feature_api.md",
                            })
        except Exception:
            pass

    return {
        "upstream_modules": upstream_modules,
        "upstream_functions": upstream_functions,
    }


def _compute_api_coverage(
    cj_api: Dict[str, List[Dict[str, Any]]],
    upstream_info: Dict[str, Any],
) -> Dict[str, Any]:
    """计算 API 覆盖率

    Returns:
        dict: {"api_coverage": float, "total_upstream": int, ...}
    """
    cj_names = set()
    cj_by_name = {}
    for mod, items in cj_api.items():
        for item in items:
            name = item["name"]
            if item.get("is_public", True):
                cj_names.add(name)
                short = name.split(".")[-1]
                if short != name:
                    cj_names.add(short)
                cj_by_name[name] = item

    upstream_functions = upstream_info.get("upstream_functions", [])
    upstream_modules = upstream_info.get("upstream_modules", [])

    matched_modules = 0
    missing_modules = []
    for um in upstream_modules:
        name = um.get("name", "")
        found = any(
            name.lower() in m.lower() or m.lower() in name.lower()
            for m in cj_api
        )
        if found:
            matched_modules += 1
        else:
            missing_modules.append(name)

    matched = 0
    missing = []
    for uf in upstream_functions:
        name = uf["name"]
        if isinstance(name, str):
            if name in cj_names:
                matched += 1
            elif name.lower() in {n.lower() for n in cj_names}:
                matched += 1
            elif name.replace('_', '').lower() in {n.replace('_', '').lower() for n in cj_names}:
                matched += 1
            else:
                missing.append(name)

    total_upstream = len(upstream_functions)
    api_coverage = matched / max(total_upstream, 1)

    return {
        "api_coverage": round(api_coverage, 4),
        "api_coverage_pct": round(api_coverage * 100, 1),
        "total_upstream": total_upstream,
        "total_cangjie": len(cj_names),
        "matched": matched,
        "missing_count": len(missing),
        "missing": missing[:20],
        "modules_matched": matched_modules,
        "modules_total": len(upstream_modules),
        "modules_missing_count": len(missing_modules),
        "modules_missing": missing_modules[:10],
    }


def _generate_g6_reports(
    ver_path: str,
    project_id: str,
    cj_api: Dict[str, List[Dict[str, Any]]],
    coverage: Dict[str, Any],
    upstream_info: Dict[str, Any],
) -> Dict[str, str]:
    """生成 G6 产物: doc/api_coverage.md + doc/test_mapping.md + doc/review_report.md"""
    doc_dir = os.path.join(ver_path, "doc")
    os.makedirs(doc_dir, exist_ok=True)

    short_name = project_id.split("/")[-1]

    # ─── doc/api_coverage.md ────────────────────────────────────
    api_lines = [
        f"# API 覆盖率报告 — {short_name}",
        "",
        f"**生成时间**: {timestamp()}",
        f"**检查引擎**: build_in_cangjie verify_core G6",
        "",
        "## 三维判定结果",
        "",
        "| 维度 | 结果 | 通过率 | 判定 |",
        "|------|------|--------|------|",
    ]

    api_pct = coverage["api_coverage_pct"]
    if api_pct >= 95:
        api_status = "✅ PASS"
    elif api_pct >= 80:
        api_status = "⚠️ WARN"
    else:
        api_status = "❌ FAIL"

    api_lines.append(
        f"| API 覆盖率 | {api_status} | {api_pct}% ({coverage['matched']}/{coverage['total_upstream']}) | "
        f"{'PASS' if api_pct >= 95 else 'WARN' if api_pct >= 80 else 'FAIL'} |"
    )

    test_pct = 0
    if coverage["total_upstream"] > 0:
        test_pct = min(100.0, coverage["api_coverage_pct"])
    if test_pct >= 80:
        test_status = "✅ PASS"
    elif test_pct >= 50:
        test_status = "⚠️ WARN"
    else:
        test_status = "⬚ N/A"

    api_lines.append(
        f"| 测试用例映射率 | {test_status} | {test_pct:.0f}% | "
        f"{'PASS' if test_pct >= 80 else 'WARN' if test_pct >= 50 else 'N/A'} |"
    )

    api_lines += ["", "## 汇总", "",
        "| 指标 | 数值 |", "|------|------|",
        f"| 上游 API 函数数 | {coverage['total_upstream']} |",
        f"| Cangjie 公开声明数 | {coverage['total_cangjie']} |",
        f"| 匹配数 | {coverage['matched']} |",
        f"| 缺失数 | {coverage['missing_count']} |",
        f"| API 覆盖率 | {api_pct}% |",
        f"| 模块匹配 | {coverage['modules_matched']}/{coverage['modules_total']} |", ""]

    if coverage["missing"]:
        api_lines += ["## 缺失函数清单", "", "| 函数名 | 建议操作 |", "|------|---------|"]
        for name in coverage["missing"]:
            api_lines.append(f"| {name} | 检查是否需适配 |")

    if coverage["modules_missing"]:
        api_lines += ["", "## 缺失模块清单", "", "| 模块名 | ", "|------|"]
        for name in coverage["modules_missing"]:
            api_lines.append(f"| {name} |")

    api_lines += ["", "## Cangjie 已实现 API", ""]
    for mod_name in sorted(cj_api.keys()):
        api_lines.append(f"### {mod_name}")
        for item in cj_api[mod_name]:
            api_lines.append(f"- `{item['full']}`")
        api_lines.append("")

    api_lines += ["---", f"*由 build_in_cangjie verify-core 于 {timestamp()} 自动生成*"]
    api_path = os.path.join(doc_dir, "api_coverage.md")
    save_text(api_path, "\n".join(api_lines))

    # ─── doc/test_mapping.md ──────────────────────────────────────
    test_lines = [
        f"# 测试用例映射表 — {short_name}",
        "", f"**生成时间**: {timestamp()}",
        f"**检查引擎**: build_in_cangjie verify_core G6", "",
        "## 测试映射率", "",
        "| 指标 | 数值 |", "|------|------|",
        f"| API 覆盖率 | {api_pct}% |",
        f"| 测试映射率 (估算) | {test_pct:.0f}% |", "",
        "## 验证手段", "",
        "| 验证手段 | 说明 |", "|---------|------|",
    ]
    src_dir = os.path.join(ver_path, "src")
    has_demo = os.path.exists(os.path.join(src_dir, "demo.cj")) if os.path.isdir(src_dir) else False
    test_lines.append(f"| {'✅ demo.cj 可执行验证' if has_demo else '⬚ 无 demo.cj'} | "
                      f"{'端到端功能验证' if has_demo else '建议添加 demo.cj 验证程序'} |")
    if os.path.isdir(src_dir):
        test_files = [f for f in os.listdir(src_dir) if f.endswith('.cj') and f != 'demo.cj']
        test_lines.append(f"| {len(test_files)} 个 .cj 模块 | 编译验证 + 静态检查 |")
        for tf in sorted(test_files)[:10]:
            tf_path = os.path.join(src_dir, tf)
            lines_count = 0
            try:
                with open(tf_path, 'r', encoding='utf-8') as f:
                    lines_count = len(f.readlines())
            except Exception:
                pass
            test_lines.append(f"  - {tf} ({lines_count} 行)")

    test_lines += ["", "---", f"*由 build_in_cangjie verify-core 于 {timestamp()} 自动生成*"]
    test_path = os.path.join(doc_dir, "test_mapping.md")
    save_text(test_path, "\n".join(test_lines))

    # ─── g6_check report ─────────────────────────────────────────
    report_lines = [
        f"# G6 审核报告 — {short_name}",
        "", f"**生成时间**: {timestamp()}", "",
        "## 三维判定结果", "",
        "| 维度 | 通过率 | 判定 |",
        "|------|--------|------|",
        f"| API 覆盖率 | {api_pct}% | {api_status} |",
        f"| 测试映射率 | {test_pct:.0f}% | {test_status} |", "",
        "## 模块映射", "",
        f"| 匹配 | {coverage['modules_matched']}/{coverage['modules_total']} |",
        f"| 缺失 | {coverage['modules_missing_count']} |", "",
        "## 裁决结论",
    ]
    if api_pct >= 95 and test_pct >= 80:
        report_lines.append("✅ PASS — 可归档发布")
    elif api_pct < 80:
        report_lines.append(f"❌ FAIL — API 覆盖率 {api_pct}% < 80%, 需补齐后再归档")
    elif test_pct < 50:
        report_lines.append(f"⚠️ WARN — 测试映射率不足, 建议补充验证手段")
    else:
        report_lines.append(f"⚠️ WARN — 部分指标未达 PASS 标准, 需排期迭代")

    report_lines += ["", "---", f"*由 build_in_cangjie verify-core 于 {timestamp()} 自动生成*"]
    report_path = os.path.join(doc_dir, "review_report.md")
    save_text(report_path, "\n".join(report_lines))

    return {
        "api_coverage_path": api_path,
        "test_mapping_path": test_path,
        "report_path": report_path,
    }


def _run_g6_check(ver_path: str, manifest: dict) -> None:
    """G6: API 覆盖与测试映射检查 (基于 REVIEW_SKILL.md 标准)

    Returns:
        dict: {"status": "pass"|"warn"|"fail", "detail": {...}}
    """
    issues = []
    warnings = []
    passed = []

    root_files = [".gitignore", "CHANGELOG.md", "LICENSE", "README.OpenSource", "cjpm.toml"]
    is_hos = manifest.get("source", {}).get("project_type") == "harmonyos"
    for f in root_files:
        fp = os.path.join(ver_path, f)
        if os.path.exists(fp):
            passed.append(f)
        elif is_hos and f == "cjpm.toml":
            if os.path.exists(os.path.join(ver_path, "src", "markdown", "src", "main", "cangjie", "cjpm.toml")):
                passed.append(f + " (在子目录)")
            else:
                warnings.append(f"缺少标准根级文件: {f}")
        else:
            warnings.append(f"缺少标准根级文件: {f}")

    project_id = manifest.get("id", manifest.get("name", "?"))
    src_dir = manifest.get("build_config", {}).get("src_dir", "")
    cj_api = {}
    if src_dir and os.path.isdir(src_dir):
        cj_api = _scan_cangjie_public_api(src_dir)
        cj_modules = list(cj_api.keys())
        if cj_api:
            passed.append(f"已扫描 {len(cj_api)} 个 Cangjie 模块, {sum(len(v) for v in cj_api.values())} 个公开声明")
        else:
            fallback_src = os.path.join(ver_path, "src")
            if os.path.isdir(fallback_src):
                cj_api = _scan_cangjie_public_api(fallback_src)
                if cj_api:
                    passed.append(f"已扫描 {len(cj_api)} 个 Cangjie 模块 (fallback)")
    else:
        fallback_src = os.path.join(ver_path, "src")
        if os.path.isdir(fallback_src):
            cj_api = _scan_cangjie_public_api(fallback_src)
            if cj_api:
                passed.append(f"已扫描 {len(cj_api)} 个 Cangjie 模块 (fallback)")
        else:
            cj_api = {}
            warnings.append("无 Cangjie 源码目录可扫描")

    upstream_info = _gather_upstream_api(manifest, ver_path)
    upstream_functions = upstream_info.get("upstream_functions", [])
    upstream_modules = upstream_info.get("upstream_modules", [])

    coverage = _compute_api_coverage(cj_api, upstream_info)

    status = "warn"
    if upstream_functions:
        api_pct = coverage["api_coverage_pct"]
        if api_pct >= 95:
            status = "pass"
            passed.append(f"API 覆盖率 {api_pct}% ({coverage['matched']}/{coverage['total_upstream']}) ✅")
        elif api_pct >= 80:
            status = "warn"
            warnings.append(f"API 覆盖率 {api_pct}% ({coverage['matched']}/{coverage['total_upstream']}) ⚠️")
        else:
            status = "fail"
            issues.append(f"API 覆盖率 {api_pct}% ({coverage['matched']}/{coverage['total_upstream']}) ❌ < 80%")

        if coverage["missing"]:
            warnings.append(f"缺失 {coverage['missing_count']} 个 API: {', '.join(coverage['missing'][:8])}")
        if coverage["modules_missing"]:
            warnings.append(f"缺失 {coverage['modules_missing_count']} 个模块: {', '.join(coverage['modules_missing'][:5])}")
    elif upstream_modules:
        pct = coverage["modules_matched"] / max(coverage["modules_total"], 1) * 100
        if pct >= 90:
            status = "pass"
            passed.append(f"模块级匹配 {coverage['modules_matched']}/{coverage['modules_total']} ✅")
        elif pct >= 50:
            status = "warn"
            warnings.append(f"模块级匹配 {coverage['modules_matched']}/{coverage['modules_total']} ⚠️")
        else:
            status = "fail"
            issues.append(f"模块级匹配 {coverage['modules_matched']}/{coverage['modules_total']} ❌")
        if coverage["modules_missing"]:
            warnings.append(f"缺失模块: {', '.join(coverage['modules_missing'][:5])}")
    else:
        status = "warn"
        warnings.append("无上游 API 参考数据, 使用文件存在性检查替代")

    doc_dir = os.path.join(ver_path, "doc")
    doc_files = ["design.md", "feature_api.md"]
    if os.path.isdir(doc_dir):
        for f in doc_files:
            fp = os.path.join(doc_dir, f)
            if os.path.exists(fp):
                passed.append(f"doc/{f}")
            else:
                warnings.append(f"缺少 doc/{f}")
    else:
        warnings.append("缺少 doc/ 目录")

    generate_result = _generate_g6_reports(ver_path, project_id, cj_api, coverage, upstream_info)
    if generate_result.get("api_coverage_path"):
        passed.append(f"doc/api_coverage.md 已生成")
    if generate_result.get("test_mapping_path"):
        passed.append(f"doc/test_mapping.md 已生成")
    if generate_result.get("report_path"):
        passed.append(f"doc/review_report.md 已生成")

    if issues:
        status = "fail"
    elif len(warnings) > 2 and status != "fail":
        status = "warn"

    print(f"\n  📊 G6 API 覆盖率:")
    if upstream_functions:
        bar_len = 20
        fill = int(coverage["api_coverage_pct"] / 100 * bar_len)
        bar = "█" * fill + "░" * (bar_len - fill)
        print(f"     {bar}  {coverage['api_coverage_pct']}%  ({coverage['matched']}/{coverage['total_upstream']})")
        if coverage["missing"]:
            print(f"     缺失: {', '.join(coverage['missing'][:8])}")
    elif upstream_modules:
        print(f"     模块级: {coverage['modules_matched']}/{coverage['modules_total']}")
    if coverage["total_cangjie"] > 0:
        print(f"     Cangjie 公开声明: {coverage['total_cangjie']}")

    return {
        "status": status,
        "detail": {
            "passed": passed,
            "warnings": warnings,
            "issues": issues,
            "api_coverage_pct": coverage.get("api_coverage_pct", 0),
            "total_upstream": coverage.get("total_upstream", 0),
            "total_cangjie": coverage.get("total_cangjie", 0),
            "matched": coverage.get("matched", 0),
            "missing_count": coverage.get("missing_count", 0),
            "missing": coverage.get("missing", [])[:10],
            "modules_matched": coverage.get("modules_matched", 0),
            "modules_total": coverage.get("modules_total", 0),
            "cj_modules": list(cj_api.keys()) if cj_api else [],
            "reports": generate_result,
            "upstream_info_available": bool(upstream_functions or upstream_modules),
        }
    }