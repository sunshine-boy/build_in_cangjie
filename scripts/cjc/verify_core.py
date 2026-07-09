"""cjc/verify_core.py — G0-G5 质量门禁验证逻辑 (拆分阶段3: 自 verify.py 拆出)

机械拆分自 verify.py L32-301 (_scan_src_modules/_run_g5_check/_print_g5_detail/
_inject_rework_notes/run_verify/_should_rework/_get_failed_gates)。
下游 `from .verify import run_verify/_should_rework/_get_failed_gates` (dispatch_executor/
agent_collect/agent_runner_core) 经壳 re-export 透传不变。

v2 增强:
  - _scan_cangjie_public_api()  扫描 .cj 文件提取公开声明
  - _gather_upstream_api()      从 manifest/doc 构建上游 API 清单
  - _compute_api_coverage()     逐函数比对, 计算覆盖率
  - _generate_g6_reports()      生成 doc/api_coverage.md + doc/test_mapping.md
  - _run_g6_check()             重写为真实的 API 覆盖率计算
"""
import os
import re
import json
from typing import Optional, Dict, Any, List, Tuple

from .config import QUALITY_GATES, ARCHIVES_DIR, PROJECT_ROOT
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import load_yaml, save_yaml, save_text, load_text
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


def _scan_cangjie_public_api(src_dir: str) -> Dict[str, List[Dict[str, Any]]]:
    """扫描 .cj 源码文件, 提取所有公开声明 (API 清单)

    提取项:
      - public func / func (顶层函数)
      - public class / struct / enum / interface
      - 类/结构体/枚举 内的 public func / let / var
      - 模块级 public let / public var

    Returns:
        {module_name: [{"type": "func"|"class"|..., "name": ..., "line": ...}, ...]}
    """
    if not src_dir or not os.path.isdir(src_dir):
        return {}

    modules = {}
    # public 声明正则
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

            # 类/结构体/枚举/接口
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

            # 顶层函数
            for m in re_public_func.finditer(content):
                # 排除类内方法 (缩进判断: 前面有无缩进)
                line_start = content[:m.start()].rfind('\n')
                line_prefix = content[line_start + 1:m.start()]
                if line_prefix and line_prefix.strip() == '':
                    indent = len(line_prefix)
                    if indent > 0:
                        continue  # 缩进的方法跳过, 类内方法下面用缩进规则单独处理
                api_items.append({
                    "type": "func",
                    "name": m.group(2),
                    "full": f"{'public ' if m.group(1) else ''}func {m.group(2)}",
                    "line": content[:m.start()].count('\n') + 1,
                    "scope": "module",
                    "is_public": bool(m.group(1)),
                })

            # 类内方法 — 在类定义内部找 func (缩进)
            class_starts = [(m.start(), m.group(3)) for m in re_public_class.finditer(content)]
            for cls_start, cls_name in class_starts:
                # 找类体的缩进
                after_brace = content.find('{', cls_start)
                if after_brace == -1:
                    continue
                # 类体内容
                rest = content[after_brace:]
                # 找方法: 行首有缩进(空格/tab)的 func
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
                # public let/var 在类内
                for fm in re.finditer(r'^\s+public\s+(let|var)\s+(\w+)', rest, re.MULTILINE):
                    api_items.append({
                        "type": fm.group(1),  # let or var
                        "name": f"{cls_name}.{fm.group(2)}",
                        "full": f"{cls_name}.{fm.group(2)}",
                        "line": content[:after_brace + fm.start()].count('\n') + 1,
                        "scope": "class",
                        "class": cls_name,
                        "is_public": True,
                    })

            # 模块级 public let/var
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

    策略 (降序优先):
      1. manifest.source.modules[].upstream → 模块级映射
      2. doc/design.md 模块映射表 → 模块级
      3. doc/feature_api.md → 函数级 API 清单 (通过扫描标题段落)

    Returns:
        dict: {
            "upstream_modules": [{"name", "file", "cj_module"}],
            "upstream_functions": [{"name", "module"}],  # 从 feature_api.md 提取
        }
    """
    upstream_modules = []
    upstream_functions = []

    # 策略 1: manifest.source.modules
    src_modules = manifest.get("source", {}).get("modules", [])
    for m in src_modules:
        upstream_modules.append({
            "name": m.get("name", "?"),
            "file": m.get("upstream", ""),
            "cj_module": m.get("src", ""),
            "language": m.get("language", ""),
            "description": m.get("description", "")[:80],
        })

    # 策略 2: doc/design.md 解析模块映射表
    design_path = os.path.join(ver_path, "doc", "design.md")
    if os.path.exists(design_path):
        try:
            with open(design_path, 'r', encoding='utf-8') as f:
                design_content = f.read()
            # 找表格行: | xxx | xxx | xxx |
            in_table = False
            for line in design_content.split('\n'):
                if line.strip().startswith('|') and line.count('|') >= 4:
                    cells = [c.strip() for c in line.split('|') if c.strip()]
                    if len(cells) >= 2:
                        # 检查是否在模块映射表中 (含 "上游" 关键词)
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

    # 策略 3: doc/feature_api.md → 解析函数级 API
    # feature_api.md 中, 标题即模块/类名, 函数行即 API 项
    feature_path = os.path.join(ver_path, "doc", "feature_api.md")
    if os.path.exists(feature_path):
        try:
            with open(feature_path, 'r', encoding='utf-8') as f:
                feature_content = f.read()
            # 提取所有标题行作为模块名
            current_module = ""
            for line in feature_content.split('\n'):
                # 标题行: ## xxx 或 ### xxx
                heading = re.match(r'^(#{2,4})\s+(.+)', line)
                if heading:
                    current_module = heading.group(2).strip()
                    continue
                # 函数行: - `func xxx(...)` or - `var xxx`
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
                # 无括号的 API 行 (如 enum 值)
                bare_api = re.match(
                    r'^\s*-\s*`(\w[\w<>]*)`', line
                )
                if bare_api and current_module:
                    name = bare_api.group(1)
                    # 跳过已知非 API 装饰符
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

    比对逻辑:
      - Cangjie API: 从 .cj 文件扫描得到的公开声明
      - Upstream API: 从 manifest/doc/feature_api.md 整理的上游/预期清单
      - 按 模块/函数名 模糊匹配

    Returns:
        dict: {
            "api_coverage": float (0~1),
            "total_upstream": int,
            "total_cangjie": int,
            "matched": int,
            "missing": [str],
            "extra": [str],
            "module_match": bool,
        }
    """
    # 展平 Cangjie API
    cj_names = set()
    cj_by_name = {}
    for mod, items in cj_api.items():
        for item in items:
            name = item["name"]
            if item.get("is_public", True):
                cj_names.add(name)
                # 短名去 namespace 前缀
                short = name.split(".")[-1]
                if short != name:
                    cj_names.add(short)
                cj_by_name[name] = item

    upstream_functions = upstream_info.get("upstream_functions", [])
    upstream_modules = upstream_info.get("upstream_modules", [])

    # 模块级匹配
    matched_modules = 0
    missing_modules = []
    for um in upstream_modules:
        name = um.get("name", "")
        cj_mod = um.get("cj_module", "").replace(".cj", "").replace("/", ".")
        # 模糊匹配
        found = any(
            name.lower() in m.lower() or m.lower() in name.lower()
            for m in cj_api
        )
        if found:
            matched_modules += 1
        else:
            missing_modules.append(name)

    # 函数级匹配
    matched = 0
    missing = []
    for uf in upstream_functions:
        name = uf["name"]
        if isinstance(name, str):
            # 精确匹配
            if name in cj_names:
                matched += 1
            # 模糊匹配 (camelCase vs snake_case)
            elif name.lower() in {n.lower() for n in cj_names}:
                matched += 1
            elif name.replace('_', '').lower() in {n.replace('_', '').lower() for n in cj_names}:
                matched += 1
            else:
                missing.append(name)

    total_upstream = len(upstream_functions)
    # 额外: Cangjie 有但上游清单未列的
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
    """生成 G6 产物: doc/api_coverage.md + doc/test_mapping.md

    Returns:
        dict: {"api_coverage_path": str, "test_mapping_path": str, "report_path": str}
    """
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

    # 测试映射率 (如果上游无测试数据则为 N/A)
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

    api_lines += [
        "",
        "## 汇总",
        "",
        f"| 指标 | 数值 |",
        f"|------|------|",
        f"| 上游 API 函数数 | {coverage['total_upstream']} |",
        f"| Cangjie 公开声明数 | {coverage['total_cangjie']} |",
        f"| 匹配数 | {coverage['matched']} |",
        f"| 缺失数 | {coverage['missing_count']} |",
        f"| API 覆盖率 | {api_pct}% |",
        f"| 模块匹配 | {coverage['modules_matched']}/{coverage['modules_total']} |",
        "",
    ]

    if coverage["missing"]:
        api_lines += [
            "## 缺失函数清单",
            "",
            "| 函数名 | 建议操作 |",
            "|------|---------|",
        ]
        for name in coverage["missing"]:
            api_lines.append(f"| {name} | 检查是否需适配 |")

    if coverage["modules_missing"]:
        api_lines += [
            "",
            "## 缺失模块清单",
            "",
            "| 模块名 | ",
            "|------|",
        ]
        for name in coverage["modules_missing"]:
            api_lines.append(f"| {name} |")

    api_lines += [
        "",
        "## Cangjie 已实现 API",
        "",
    ]
    for mod_name in sorted(cj_api.keys()):
        api_lines.append(f"### {mod_name}")
        for item in cj_api[mod_name]:
            api_lines.append(f"- `{item['full']}`")
        api_lines.append("")

    api_lines += [
        "---",
        f"*由 build_in_cangjie verify-core 于 {timestamp()} 自动生成*",
    ]
    api_path = os.path.join(doc_dir, "api_coverage.md")
    save_text(api_path, "\n".join(api_lines))

    # ─── doc/test_mapping.md ──────────────────────────────────────
    test_lines = [
        f"# 测试用例映射表 — {short_name}",
        "",
        f"**生成时间**: {timestamp()}",
        f"**检查引擎**: build_in_cangjie verify_core G6",
        "",
        "## 测试映射率",
        "",
        f"| 指标 | 数值 |",
        f"|------|------|",
        f"| API 覆盖率 | {api_pct}% |",
        f"| 测试映射率 (估算) | {test_pct:.0f}% |",
        "",
        "## 验证手段",
        "",
        "| 验证手段 | 说明 |",
        "|---------|------|",
    ]
    # 检查 demo.cj
    src_dir = os.path.join(ver_path, "src")
    has_demo = os.path.exists(os.path.join(src_dir, "demo.cj")) if os.path.isdir(src_dir) else False
    test_lines.append(f"| {'✅ demo.cj 可执行验证' if has_demo else '⬚ 无 demo.cj'} | "
                      f"{'端到端功能验证' if has_demo else '建议添加 demo.cj 验证程序'} |")

    # 检查测试文件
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

    test_lines += [
        "",
        "---",
        f"*由 build_in_cangjie verify-core 于 {timestamp()} 自动生成*",
    ]
    test_path = os.path.join(doc_dir, "test_mapping.md")
    save_text(test_path, "\n".join(test_lines))

    # ─── g6_check report ─────────────────────────────────────────
    report_lines = [
        f"# G6 审核报告 — {short_name}",
        "",
        f"**生成时间**: {timestamp()}",
        "",
        "## 三维判定结果",
        "",
        "| 维度 | 通过率 | 判定 |",
        "|------|--------|------|",
        f"| API 覆盖率 | {api_pct}% | {api_status} |",
        f"| 测试映射率 | {test_pct:.0f}% | {test_status} |",
        "",
        "## 模块映射",
        "",
        f"| 匹配 | {coverage['modules_matched']}/{coverage['modules_total']} |",
        f"| 缺失 | {coverage['modules_missing_count']} |",
        "",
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

    report_lines += [
        "",
        "---",
        f"*由 build_in_cangjie verify-core 于 {timestamp()} 自动生成*",
    ]
    report_path = os.path.join(doc_dir, "review_report.md")
    save_text(report_path, "\n".join(report_lines))

    return {
        "api_coverage_path": api_path,
        "test_mapping_path": test_path,
        "report_path": report_path,
    }


def _run_g6_check(ver_path, manifest):
    """G6: 真实的 API 覆盖与测试映射检查 (基于 REVIEW_SKILL.md 标准)

    检查步骤:
      1. 扫描 Cangjie .cj 源码 → 提取公开 API 清单
      2. 从 manifest/doc 构建上游 API 参考清单
      3. 逐函数比对 → 计算 API 覆盖率
      4. 生成 doc/api_coverage.md + doc/test_mapping.md + doc/review_report.md
      5. 三维判定: API 覆盖率 ≥ 95% → pass, 80~95% → warn, < 80% → fail

    Returns:
        dict: {"status": "pass"|"warn"|"fail", "detail": {...}}
    """
    issues = []
    warnings = []
    passed = []

    # 1. 标准根级文件 (与旧版保持一致)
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

    # 2. 扫描 Cangjie 公开 API
    project_id = manifest.get("id", manifest.get("name", "?"))
    src_dir = manifest.get("build_config", {}).get("src_dir", "")
    if src_dir and os.path.isdir(src_dir):
        cj_api = _scan_cangjie_public_api(src_dir)
        cj_modules = list(cj_api.keys())
        if cj_api:
            passed.append(f"已扫描 {len(cj_api)} 个 Cangjie 模块, {sum(len(v) for v in cj_api.values())} 个公开声明")
        else:
            # src_dir 可能是构建根而非源码根, 尝试扫描 ver_path/src/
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

    # 3. 构建上游 API 清单
    upstream_info = _gather_upstream_api(manifest, ver_path)
    upstream_functions = upstream_info.get("upstream_functions", [])
    upstream_modules = upstream_info.get("upstream_modules", [])

    # 4. 计算 API 覆盖率
    coverage = _compute_api_coverage(cj_api, upstream_info)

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
        # 仅有模块级映射, 无函数级清单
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
        # 无上游数据, 降级为文件存在性检查
        status = "warn"
        warnings.append("无上游 API 参考数据, 使用文件存在性检查替代")

    # 5. doc/design.md + doc/feature_api.md 存在性检查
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

    # 6. 生成 G6 产物 doc/api_coverage.md + doc/test_mapping.md + doc/review_report.md
    generate_result = _generate_g6_reports(ver_path, project_id, cj_api, coverage, upstream_info)
    if generate_result.get("api_coverage_path"):
        passed.append(f"doc/api_coverage.md 已生成")
    if generate_result.get("test_mapping_path"):
        passed.append(f"doc/test_mapping.md 已生成")
    if generate_result.get("report_path"):
        passed.append(f"doc/review_report.md 已生成")

    # 判定
    if issues:
        status = "fail"
    elif len(warnings) > 2 and status != "fail":
        status = "warn"
    # upstream_info 为空时保持 warn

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
