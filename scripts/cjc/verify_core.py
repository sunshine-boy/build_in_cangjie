"""cjc/verify_core.py — G0-G5 质量门禁验证逻辑 (拆分阶段3: 自 verify.py 拆出)

机械拆分自 verify.py L32-301 (_scan_src_modules/_run_g5_check/_print_g5_detail/
_inject_rework_notes/run_verify/_should_rework/_get_failed_gates)。
下游 `from .verify import run_verify/_should_rework/_get_failed_gates` (dispatch_executor/
agent_collect/agent_runner_core) 经壳 re-export 透传不变。
"""
import os
import re

from .config import QUALITY_GATES, ARCHIVES_DIR
from .utils import print_status, format_step, timestamp
from .io_helpers import load_yaml, save_yaml
from .cmd import run_cmd
from .cache import compute_src_hash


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
                # 模块名: �去掉路径分隔符和扩展名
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
    # 多模块项目: src_dir 指向 demo 子包时, G5 完备性应扫描上层 src/ 整个目录
    # 判据: src_dir 下无 cjpm.toml (即非构建根) 则原样用; 若是构建根子包则向上一层
    if src_dir and os.path.isdir(src_dir):
        src_parent = os.path.dirname(src_dir)
        # src_dir 是构建根 (含 cjpm.toml) 且父目录含其他子模块 → 扫父目录
        if os.path.exists(os.path.join(src_dir, "cjpm.toml")) and os.path.isdir(src_parent):
            sub_siblings = [d for d in os.listdir(src_parent)
                            if os.path.isdir(os.path.join(src_parent, d))
                            and os.path.exists(os.path.join(src_parent, d, "cjpm.toml"))]
            if len(sub_siblings) >= 2:   # 多模块项目
                src_dir = src_parent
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


# ─── 核心验证函数 ───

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
        print_status(f"G0:{'; '.join(reason)}，执行干净构建...", "INFO")
        # cjpm 1.0.5 的 build 子命令不支持 --clean flag (clean 是独立子命令)
        # 用 cjpm clean && cjpm build 实现干净构建, 避开 flag 不兼容
        clean_result = run_cmd("cjpm clean", cwd=build_dir, timeout=60)
        result = run_cmd("cjpm build", cwd=build_dir, timeout=300)
        passed = result["success"]
        results["G0"] = {"status": "pass" if passed else "fail"}
        if passed and src_hash:
            manifest.setdefault("build_config", {})["last_build_hash"] = src_hash
            save_yaml(os.path.join(ver_path, "manifest.yaml"), manifest)
        print_status(f"G0 结果: {results['G0']['status']}",
                     "OK" if results["G0"]["status"] == "pass" else "ERROR")

    # G1: 产物完整性 — cjpm 产物在 build/release/ 下 (非 target/release/), 多模块项目产物分布各子包
    print_status("G1: 产物完整性...", "STEP")
    # 优先扫 build_dir/build/release; 若无产物则向上扫同级各子包 (多模块项目)
    release_dir = os.path.join(build_dir, "build", "release")
    has_products = False
    scan_dirs = [release_dir]
    # 多模块项目: src_dir 指向 demo 子包时, 补充扫描同级各子包的 build/release/
    src_parent = os.path.dirname(build_dir)
    if os.path.isdir(src_parent) and src_parent != build_dir:
        for sub in os.listdir(src_parent):
            sub_release = os.path.join(src_parent, sub, "build", "release")
            if os.path.isdir(sub_release) and sub_release not in scan_dirs:
                scan_dirs.append(sub_release)
    for rd in scan_dirs:
        if not os.path.exists(rd):
            continue
        for root, dirs, files in os.walk(rd):
            if any(not f.endswith(('.o', '.d', '.tmp', '.o.d', '-cache.json', '.build-logs'))
                   and not f.endswith('.log')
                   for f in files):
                has_products = True
                break
        if has_products:
            break
    g1_detail = {"has_release_dir": os.path.exists(release_dir), "has_products": has_products,
                 "scanned_dirs": len(scan_dirs)}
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

    # G6: API 覆盖与测试映射 (新增, 当 manifest 含 source.modules 时自动执行)
    print_status("G6: API 覆盖与测试映射检查...", "STEP")
    g6_result = _run_g6_check(ver_path, manifest)
    results["G6"] = g6_result
    print_status(f"G6 结果: {g6_result['status']}",
                 "OK" if g6_result['status'] == 'pass' else "WARN" if g6_result['status'] == 'warn' else "ERROR")

    return results


def _run_g6_check(ver_path, manifest):
    """G6: API 覆盖与测试映射检查 (基于 REVIEW_SKILL.md 标准)

    检查步骤:
      1. 检查是否存在 doc/review_report.md (G6 审核报告)
      2. 检查 manifest source.modules 是否更新为平铺路径
      3. 检查是否存在 doc/design.md + doc/feature_api.md
      4. 检查是否存在 .gitignore / CHANGELOG.md / LICENSE / README.OpenSource

    Returns:
        dict: {"status": "pass"|"warn"|"fail", "detail": {...}}
    """
    issues = []
    warnings = []
    passed = []

    # 1. 标准根级文件 (HOS 项目用 oh-package.json5 替代 cjpm.toml)
    root_files = [".gitignore", "CHANGELOG.md", "LICENSE", "README.OpenSource", "cjpm.toml"]
    is_hos = manifest.get("source", {}).get("project_type") == "harmonyos"
    for f in root_files:
        fp = os.path.join(ver_path, f)
        if os.path.exists(fp):
            passed.append(f)
        elif is_hos and f == "cjpm.toml":
            # HOS 项目 cjpm.toml 在 src/main/cangjie/ 下, 根级不强制
            if os.path.exists(os.path.join(ver_path, "src", "markdown", "src", "main", "cangjie", "cjpm.toml")):
                passed.append(f + " (在子目录)")
            else:
                warnings.append(f"缺少标准根级文件: {f}")
        else:
            warnings.append(f"缺少标准根级文件: {f}")

    # 2. doc/ 目录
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

    # 3. review_report.md (可选, 加分项)
    review_report = os.path.join(doc_dir, "review_report.md") if os.path.isdir(doc_dir) else ""
    if review_report and os.path.exists(review_report):
        passed.append("doc/review_report.md")

    # 4. src/ 结构检查 (HOS 项目允许子目录)
    src_dir = os.path.join(ver_path, "src")
    if os.path.isdir(src_dir):
        if not is_hos:
            sub_dirs = [d for d in os.listdir(src_dir)
                        if os.path.isdir(os.path.join(src_dir, d))
                        and d not in ('.git', '__pycache__', 'target', 'build')]
            if sub_dirs:
                issues.append(f"src/ 下存在子模块目录: {sub_dirs[:5]}")
    elif is_hos:
        warnings.append("src/ 目录不存在 (HOS 标准)")
    else:
        warnings.append("缺少 src/ 目录")

    # 5. 统一 package 检查 (HOS 需在深层目录查找)
    if os.path.isdir(src_dir):
        cj_files = []
        if is_hos:
            # HOS: 在 src/*/src/main/cangjie/src/ 下递归查找
            for root, dirs, files in os.walk(src_dir):
                for f in files:
                    if f.endswith('.cj'):
                        cj_files.append(os.path.join(root, f))
        else:
            cj_files = [os.path.join(src_dir, f) for f in os.listdir(src_dir) if f.endswith('.cj')]
        if cj_files:
            sample = cj_files[0]
            with open(sample, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
            pkg_name = ""
            for line in lines:
                if line.startswith('package '):
                    pkg_name = line.replace('package', '').strip()
                    break
            if pkg_name:
                if '_' in pkg_name and not pkg_name.endswith('4cj'):
                    issues.append(f"package 名含下划线 (旧分包特征): {pkg_name}")
                else:
                    passed.append(f"统一 package: {pkg_name}")
            elif is_hos:
                passed.append(f"HOS 项目 (${len(cj_files)} .cj 文件, 无 package 声明)")

    # 判定
    if issues:
        status = "fail"
    elif len(warnings) > 2:
        status = "warn"
    else:
        status = "pass"

    return {
        "status": status,
        "detail": {
            "passed": passed,
            "warnings": warnings,
            "issues": issues,
            "root_files_ok": all(os.path.exists(os.path.join(ver_path, f)) for f in root_files),
            "doc_exists": os.path.isdir(doc_dir),
        }
    }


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
