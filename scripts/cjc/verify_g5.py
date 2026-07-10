"""cjc/verify_g5.py — G5 功能完备性检查 (拆分自 verify_core.py)

拆出自 verify_core.py L27-166:
  - _scan_src_modules
  - _run_g5_check
  - _print_g5_detail
  - _inject_rework_notes
"""

import os
import re

from .utils import print_status, timestamp


def _scan_src_modules(src_dir: str) -> None:
    """扫描源码目录，收集所有 .cj 模块信息

    Returns:
        dict: {module_name: {path, functions, classes, lines}}
    """
    if not src_dir or not os.path.isdir(src_dir):
        return {}

    modules = {}
    for root, dirs, files in os.walk(src_dir):
        # 跳过构建产物目录
        dirs[:] = [d for d in dirs if d not in ('.git', 'target', '__pycache__', '.cj_patch_backup')]
        for fn in files:
            if fn.endswith('.cj'):
                rel_path = os.path.relpath(os.path.join(root, fn), src_dir)
                mod_name = rel_path.replace('/', '.').replace('\\', '.').replace('.cj', '')
                full_path = os.path.join(root, fn)
                with open(full_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                classes = re.findall(r'^\s*(class|interface|struct)\s+\w+', content, re.MULTILINE)
                functions = re.findall(r'^\s*(func|def|public\s+func)\s+\w+', content, re.MULTILINE)
                modules[mod_name] = {
                    "path": rel_path,
                    "lines": len(content.splitlines()),
                    "classes": len(classes),
                    "functions": len(functions),
                }
    return modules


def _run_g5_check(project_id: str, ver_path: str, manifest: dict) -> None:
    """G5: 功能完备性检查

    Returns:
        dict: {"status": "pass"|"partial"|"fail", "detail": {...}}
    """
    src_dir = manifest.get("build_config", {}).get("src_dir", "")
    if src_dir and os.path.isdir(src_dir):
        src_parent = os.path.dirname(src_dir)
        if os.path.exists(os.path.join(src_dir, "cjpm.toml")) and os.path.isdir(src_parent):
            sub_siblings = [d for d in os.listdir(src_parent)
                            if os.path.isdir(os.path.join(src_parent, d))
                            and os.path.exists(os.path.join(src_parent, d, "cjpm.toml"))]
            if len(sub_siblings) >= 2:
                src_dir = src_parent
    modules = _scan_src_modules(src_dir) if src_dir else {}

    total_modules = len(modules)
    total_classes = sum(m["classes"] for m in modules.values())
    total_functions = sum(m["functions"] for m in modules.values())
    total_lines = sum(m["lines"] for m in modules.values())

    expected = manifest.get("build_config", {}).get("expected_modules", [])
    completed = []
    missing = []

    if expected:
        for exp_mod in expected:
            found = any(exp_mod.lower() in k.lower() for k in modules)
            if found:
                completed.append(exp_mod)
            else:
                missing.append(exp_mod)
        completion_ratio = len(completed) / max(len(expected), 1)
    else:
        completion_ratio = 1.0 if total_modules >= 3 else max(total_modules / 3.0, 0.3)

    notes_path = os.path.join(ver_path, "notes.md")
    todo_count = 0
    if os.path.exists(notes_path):
        with open(notes_path, 'r', encoding='utf-8') as f:
            notes_content = f.read()
        todo_count = len(re.findall(r'(?:TODO|FIXME|待完成|未实现)', notes_content))

    if completion_ratio >= 0.9 and todo_count == 0:
        status = "pass"
    elif completion_ratio >= 0.5:
        status = "partial"
    else:
        status = "fail"

    detail = {
        "total_modules": total_modules,
        "total_classes": total_classes,
        "total_functions": total_functions,
        "total_lines": total_lines,
        "expected_count": len(expected) if expected else total_modules,
        "completed_count": len(completed) if expected else total_modules,
        "missing_count": len(missing) if expected else 0,
        "completion_ratio": round(completion_ratio, 2),
        "todo_count": todo_count,
        "missing_modules": missing[:10] if missing else [],
        "module_list": sorted(modules.keys())[:30],
    }

    return {"status": status, "detail": detail}


def _print_g5_detail(detail):
    """打印 G5 详细结果"""
    print(f"    模块总数: {detail['total_modules']}")
    print(f"    类/接口数: {detail['total_classes']}")
    print(f"    函数数: {detail['total_functions']}")
    print(f"    代码行数: {detail['total_lines']}")
    print(f"    完成率: {detail['completion_ratio']*100:.0f}%")
    print(f"    TODO 标记: {detail['todo_count']}")
    if detail.get("missing_modules"):
        print(f"    缺失模块: {', '.join(detail['missing_modules'])}")


def _inject_rework_notes(ver_path: str, gate, detail) -> None:
    """将打回原因写入 notes.md"""
    notes_path = os.path.join(ver_path, "notes.md")
    rework_entry = (
        f"\n---\n"
        f"## 打回记录 ({timestamp()})\n\n"
        f"**门禁**: {gate}\n"
        f"**原因**: {detail}\n"
        f"**操作**: 打回重做\n"
        f"**状态**: 待重做\n"
    )
    with open(notes_path, 'a', encoding='utf-8') as f:
        f.write(rework_entry)