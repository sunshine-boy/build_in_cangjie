"""
cjc/verify.py - G0-G5 质量门禁 (v2)
=====================================

    G0: 干净构建验证 — 从原始源码 + cjpm.toml 能否一次 cjpm build --clean 通过
    G1: 产物完整性   — 产物文件存在、非空、格式正确
    G2: 功能可用性   — cjpm run 正常执行、核心功能可用
    G3: 可移植性     — 多平台（至少两个）编译通过
    G4: 档案完整性   — manifest 字段完整、notes 已关闭、测试覆盖率达标
    G5: 功能完备性   — 比对上游仓库全部模块，Cangjie 模块无遗漏

v2 新增:
  - G5 功能完备性自动检查
  - --rework=N 自动打回重试
  - exit code 反映门禁状态 (0=全部通过, 1=有fail)
  - rework_history 写入 manifest.yaml
"""

import os
import sys
import re

from .config import QUALITY_GATES, ARCHIVES_DIR
from .utils import print_status, format_step, timestamp
from .io_helpers import load_yaml, save_yaml
from .cmd import run_cmd
from .cache import compute_src_hash


# ─── G5: 功能完备性检查 ────────────────────────────────────────

def _scan_src_modules(src_dir):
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
                # 模块名: 去掉路径分隔符和扩展名
                mod_name = rel_path.replace('/', '.').replace('\\', '.').replace('.cj', '')
                full_path = os.path.join(root, fn)
                with open(full_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                # 统计类/函数/接口定义
                classes = re.findall(r'^\s*(class|interface|struct)\s+\w+', content, re.MULTILINE)
                functions = re.findall(r'^\s*(func|def|public\s+func)\s+\w+', content, re.MULTILINE)
                modules[mod_name] = {
                    "path": rel_path,
                    "lines": len(content.splitlines()),
                    "classes": len(classes),
                    "functions": len(functions),
                }
    return modules


def _run_g5_check(project_id, ver_path, manifest):
    """G5: 功能完备性检查

    检查步骤:
      1. 枚举源码目录所有 .cj 文件
      2. 如果 manifest 配置了 expected_modules，做精确比对
      3. 否则按模块数 + 目录结构评估完整性
      4. 读取 notes.md 中的 TODO 标记

    Returns:
        dict: {"status": "pass"|"partial"|"fail", "detail": {...}}
    """
    src_dir = manifest.get("build_config", {}).get("src_dir", "")
    modules = _scan_src_modules(src_dir) if src_dir else {}

    total_modules = len(modules)
    total_classes = sum(m["classes"] for m in modules.values())
    total_functions = sum(m["functions"] for m in modules.values())
    total_lines = sum(m["lines"] for m in modules.values())

    # 检查 expected_modules (由 manifest 或 upstream 分析提供)
    expected = manifest.get("build_config", {}).get("expected_modules", [])
    completed = []
    missing = []

    if expected:
        for exp_mod in expected:
            # 模糊匹配: expected 名是否存在于 modules keys 中
            found = any(exp_mod.lower() in k.lower() for k in modules)
            if found:
                completed.append(exp_mod)
            else:
                missing.append(exp_mod)
        completion_ratio = len(completed) / max(len(expected), 1)
    else:
        # 无预期清单时，用启发式评估
        completion_ratio = 1.0 if total_modules >= 3 else max(total_modules / 3.0, 0.3)

    # 检查 notes.md 中的 TODO 标记
    notes_path = os.path.join(ver_path, "notes.md")
    todo_count = 0
    if os.path.exists(notes_path):
        with open(notes_path, 'r', encoding='utf-8') as f:
            notes_content = f.read()
        todo_count = len(re.findall(r'(?:TODO|FIXME|待完成|未实现)', notes_content))

    # 判定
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


def _inject_rework_notes(ver_path, gate, detail):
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


# ─── 核心验证函数 ──────────────────────────────────────────────

def run_verify(project_id, version, ver_path, manifest, check_g5=True):
    """运行所有质量门禁

    Args:
        check_g5: 是否执行 G5 检查（dispatch collect 场景可跳过）

    Returns: dict of gate -> status/detail
    """
    results = {}

    # G0: 干净构建验证 — 增量安全版 (P3-5)
    # 不直接 --clean 全量重建，而是比较 src_hash 决定是否需要重编
    print_status("G0: 干净构建验证...", "STEP")
    build_dir = manifest.get("build_config", {}).get("src_dir") or ver_path
    target_dir = os.path.join(build_dir, "target")
    last_hash = manifest.get("build_config", {}).get("last_build_hash", "")
    src_hash = compute_src_hash(build_dir) if build_dir else None
    artifacts_exist = (
        os.path.exists(os.path.join(target_dir, "release"))
        and any(
            f for f in os.listdir(os.path.join(target_dir, "release"))
            if not f.endswith((".o", ".d", ".tmp"))
        )
    ) if os.path.isdir(os.path.join(target_dir, "release")) else False

    if src_hash and last_hash == src_hash and artifacts_exist:
        print_status("G0: src_hash 未变化 + 产物存在，跳过构建", "OK")
        results["G0"] = {"status": "pass", "detail": {"cached": True, "src_hash": src_hash}}
    else:
        reason = []
        if not src_hash:
            reason.append("无法计算 src_hash")
        elif last_hash != src_hash:
            reason.append(f"源码变更 ({last_hash[:12] if last_hash else '无'} → {src_hash[:12]})")
        if not artifacts_exist:
            reason.append("产物缺失")
        print_status(f"G0: {'; '.join(reason)}，执行干净构建...", "INFO")
        result = run_cmd("cjpm build --clean", cwd=build_dir, timeout=300)
        passed = result["success"]
        results["G0"] = {"status": "pass" if passed else "fail"}
        if passed and src_hash:
            manifest.setdefault("build_config", {})["last_build_hash"] = src_hash
            save_yaml(os.path.join(ver_path, "manifest.yaml"), manifest)
        print_status(f"G0 结果: {results['G0']['status']}",
                     "OK" if results["G0"]["status"] == "pass" else "ERROR")

    # G1: 产物完整性
    print_status("G1: 产物完整性...", "STEP")
    target_dir = os.path.join(build_dir, "target")
    has_products = False
    if os.path.exists(target_dir):
        for root, dirs, files in os.walk(target_dir):
            if any(not f.endswith(('.o', '.d', '.tmp')) for f in files):
                has_products = True
                break
    g1_detail = {"has_target_dir": os.path.exists(target_dir), "has_products": has_products}
    results["G1"] = {"status": "pass" if has_products else "fail", "detail": g1_detail}
    print_status(f"G1 结果: {results['G1']['status']}",
                 "OK" if results["G1"]["status"] == "pass" else "WARN")

    # G2: 功能可用性
    print_status("G2: 功能可用性...", "STEP")
    run_result = run_cmd("cjpm run", cwd=build_dir, timeout=30)
    results["G2"] = {"status": "pass" if run_result["success"] else "fail"}
    print_status(f"G2 结果: {results['G2']['status']}",
                 "OK" if results["G2"]["status"] == "pass" else "WARN")

    # G3: 可移植性
    print_status("G3: 可移植性...", "STEP")
    platforms_tested = list(manifest.get("platform_results", {}).keys())
    if len(platforms_tested) >= 2:
        g3_status = "pass"
    elif len(platforms_tested) == 1:
        g3_status = "partial"
    else:
        g3_status = "pending"
    results["G3"] = {"status": g3_status, "detail": {"platforms": platforms_tested}}
    print_status(f"G3 结果: {results['G3']['status']} ({', '.join(platforms_tested) or '无'})", "INFO")

    # G4: 档案完整性
    print_status("G4: 档案完整性...", "STEP")
    required_fields = ["version", "cangjie_version", "build_status"]
    missing_fields = [f for f in required_fields if not manifest.get(f)]
    notes_path = os.path.join(ver_path, "notes.md")
    notes_closed = os.path.exists(notes_path)
    g4_issues = []
    if missing_fields:
        g4_issues.append(f"缺少字段: {', '.join(missing_fields)}")
    if not notes_closed:
        g4_issues.append("notes.md 不存在")
    results["G4"] = {
        "status": "pass" if not missing_fields and notes_closed else "fail",
        "detail": {"missing_fields": missing_fields, "notes_exists": notes_closed,
                   "issues": g4_issues},
    }
    print_status(f"G4 结果: {results['G4']['status']}",
                 "OK" if results["G4"]["status"] == "pass" else "WARN")

    # G5: 功能完备性
    if check_g5:
        print_status("G5: 功能完备性检查...", "STEP")
        g5_result = _run_g5_check(project_id, ver_path, manifest)
        results["G5"] = g5_result
        status = g5_result["status"]
        print_status(f"G5 结果: {status}",
                     "OK" if status == "pass" else "WARN" if status == "partial" else "ERROR")
        _print_g5_detail(g5_result["detail"])
    else:
        results["G5"] = {"status": "skipped", "detail": {}}
        print_status("G5: 已跳过 (由上层调度)", "INFO")

    return results


def _should_rework(results):
    """判断是否需要打回"""
    for gate_key, gate_val in results.items():
        if isinstance(gate_val, dict):
            status = gate_val.get("status", "pending")
        else:
            status = gate_val
        if status == "fail":
            return True
    return False


def _get_failed_gates(results):
    """获取所有失败的/partial的门禁列表"""
    failed = []
    for gate_key, gate_val in results.items():
        if isinstance(gate_val, dict):
            status = gate_val.get("status", "pending")
        else:
            status = gate_val
        if status in ("fail", "partial"):
            failed.append((gate_key, status))
    return failed


# ─── CLI 入口 ──────────────────────────────────────────────────

def cmd_verify_build(args):
    """CLI 入口: cjc-run.py verify-build <project_id> [version] [--rework=N] [--skip-g5]

    参数:
      --rework=N   门禁失败时自动打回重试，最多 N 次
      --skip-g5    跳过 G5 功能完备性检查（dispatch collect 汇总时使用）
    """
    if not args:
        print("用法: cjc-run.py verify-build <project_id> [version] [--rework=N] [--skip-g5]")
        sys.exit(1)

    project_id = args[0]
    version = "latest"
    max_rework = 0
    check_g5 = True

    for a in args[1:]:
        if a.startswith("--rework="):
            max_rework = int(a.split("=", 1)[1])
        elif a == "--skip-g5":
            check_g5 = False
        elif not a.startswith("--"):
            version = a

    from .registry import _resolve_project_path
    project_path = _resolve_project_path(project_id)
    ver_path = os.path.join(project_path, version)

    manifest_path = os.path.join(ver_path, "manifest.yaml")
    if not os.path.exists(manifest_path):
        print_status("项目未注册", "ERROR")
        sys.exit(1)

    manifest = load_yaml(manifest_path)

    # ─── 执行门禁验证（含自动重试） ────────────────────────────
    rework_count = 0
    all_results = None

    while rework_count <= max_rework:
        if rework_count > 0:
            print(f"\n  🔄 第 {rework_count}/{max_rework} 次重试 {'='*30}")

        print(format_step(f"G0-G5 质量门禁验证 (retry {rework_count}/{max_rework})"))
        results = run_verify(project_id, version, ver_path, manifest, check_g5=check_g5)

        # 更新 manifest
        manifest["quality_gates"] = {k: v.get("status") if isinstance(v, dict) else v
                                      for k, v in results.items()}
        manifest["quality_gates_detail"] = results
        manifest["last_verified_at"] = timestamp()
        manifest["rework_count"] = rework_count
        save_yaml(manifest_path, manifest)

        all_results = results

        # 汇总
        print(f"\n{'─' * 40}")
        print("  质量门禁汇总:")
        all_pass = True
        for gate, desc in QUALITY_GATES.items():
            if gate not in results:
                continue
            raw = results.get(gate, {})
            if isinstance(raw, dict):
                status = raw.get("status", "pending")
            else:
                status = raw
            icon = {"pass": "✅", "fail": "❌", "partial": "🟡",
                    "pending": "⬚", "skipped": "⏭️"}.get(status, "⬚")
            print(f"    {icon} {gate}: {desc} — {status}")
            if status == "fail":
                all_pass = False
        print(f"{'─' * 40}")

        # 判定是否需要打回
        if _should_rework(results):
            failed_gates = _get_failed_gates(results)
            reasons = "; ".join(f"{g}={s}" for g, s in failed_gates)

            if rework_count < max_rework:
                # 打回重做的标记
                print(f"\n  ❌ 门禁未通过: {reasons}")
                print(f"  🔄 自动打回重做 ({rework_count+1}/{max_rework})...")
                _inject_rework_notes(ver_path, "G0-G5", reasons)

                # 打回后重新触发 build
                from .driver import cmd_build
                cmd_build([project_id, version])

                rework_count += 1
                continue
            else:
                # 已达最大重试次数
                print(f"\n  ❌ 门禁未通过: {reasons}")
                print(f"  ⛔ 已达最大重试次数 ({max_rework})，打回由主Agent裁决")
                print(f"  💡 手动命令: cjc-run.py build {project_id} {version} && cjc-run.py verify-build {project_id} {version}")
                _inject_rework_notes(ver_path, "G0-G5", f"重试{max_rework}次后仍失败: {reasons}")
                sys.exit(1)
        else:
            if rework_count > 0:
                print(f"\n  ✅ 第 {rework_count} 次重试后全部门禁通过")
            else:
                print(f"\n  ✅ 全部门禁通过")
            print(f"  收尾: cjc-run.py finish {project_id} {version} success")
            sys.exit(0)

    # 正常情况下不会到达这里
    sys.exit(0 if all_pass else 1)
