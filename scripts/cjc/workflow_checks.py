"""
cjc/workflow_checks.py — 工作流合规检查 (W1-W5)
==================================================
检查构建工作流的 5 条强制性规程，确保每一步都合规执行。

W1 — 每次适配前同步主仓库
W2 — PR 原子性（一个项目一个 PR）
W3 — 本地 CI 模拟验证
W4 — 知识图谱完整性检查
W5 — 打回重做协议检查（v2 新增）

参考: build_in_harmonyos scripts/ohc/workflow_checks.py
"""

from typing import Optional, List, Dict, Any, Union
import os
import sys

from .config import PROJECT_ROOT, GRAPH_DIR, DOC_DIR, ARCHIVES_DIR
from .utils import print_status, format_step, timestamp
from .cmd import run_cmd


def check_git_sync(blocking: bool = False) -> int:
    """W1: 检查本地 main 是否与远程同步

    Returns:
        0 = 已同步, 1 = 落后, 2 = 非 git 仓库
    """
    git_dir = os.path.join(PROJECT_ROOT, ".git")
    if not os.path.exists(git_dir):
        return 2

    # 检查远程是否存在
    remote_check = run_cmd("git remote get-url origin", capture=True)
    if not remote_check["success"]:
        return 0  # 无远程，跳过

    print_status("W1: 检查主仓库同步状态...", "STEP")

    # 检查当前分支
    out = run_cmd("git rev-parse --abbrev-ref HEAD", capture=True)
    branch = out.get("stdout", "main").strip()

    # 尝试 fetch
    fetch = run_cmd(["git", "fetch", "origin", branch], capture=True, timeout=30)
    if not fetch["success"]:
        print_status("  git fetch 失败（网络问题？），跳过 W1", "WARN")
        return 0

    # 比较本地 vs 远程
    local = run_cmd(["git", "rev-parse", "HEAD"], capture=True)
    remote = run_cmd(["git", "rev-parse", f"origin/{branch}"], capture=True)

    if local["success"] and remote["success"]:
        local_sha = local["stdout"].strip()
        remote_sha = remote["stdout"].strip()
        if local_sha != remote_sha:
            print_status(f"  分支 {branch} 落后于远程，请先 git pull", "ERROR")
            if blocking:
                sys.exit(1)
            return 1

    print_status("  ✅ 主仓库已同步", "OK")
    return 0


def check_pr_atomicity(project_id: str, version: str) -> bool:
    """W2: 检查 PR 原子性

    确保一个 PR 只包含一个项目的一个版本。
    检查当前分支是否以 feat/{project}-{version} 命名。
    """
    out = run_cmd("git rev-parse --abbrev-ref HEAD", capture=True)
    branch = out.get("stdout", "").strip() if out["success"] else ""

    expected = f"feat/{project_id.replace('/', '-')}-{version}"

    if branch and branch != "main":
        if expected not in branch:
            print_status(f"W2: 当前分支 '{branch}' 不符合约定 '{expected}'", "WARN")
            print_status("  建议: git checkout -b feat/{project}-{version}", "INFO")
            return False

    print_status("W2: PR 原子性检查通过", "OK")
    return True


def check_ci_simulation(project_id: str, version: str) -> bool:
    """W3: 检查本地是否已模拟 CI 验证

    检查 archives/{project}/{version}/reports 下是否有构建报告。
    如无报告且项目已构建 (manifest build_status = built)，则自动运行 CI 脚本。
    """
    from .registry import _resolve_project_path
    ver_path = os.path.join(_resolve_project_path(project_id), version)
    report_path = os.path.join(ver_path, "reports", "build-report.md")
    manifest_path = os.path.join(ver_path, "manifest.yaml")

    if os.path.exists(report_path):
        print_status("W3: ✅ 本地 CI 模拟已验证（构建报告存在）", "OK")
        return True

    # 检查项目是否已构建
    build_status = ""
    if os.path.exists(manifest_path):
        from .io_helpers import load_yaml
        m = load_yaml(manifest_path)
        build_status = m.get("build_status", "")

    if build_status == "built":
        # 项目已构建但无报告 — 自动生成报告
        ci_script = os.path.join(PROJECT_ROOT, "ci", "cangjie", "build_and_test.sh")
        if os.path.exists(ci_script):
            print_status("W3: 项目已构建，自动生成 CI 报告...", "STEP")
            result = run_cmd(f"bash {ci_script} {project_id} {version}", timeout=120)
            if result["success"]:
                print_status("W3: ✅ CI 报告已生成", "OK")
                return True
            else:
                print_status(f"W3: CI 脚本执行异常: {result.get('stderr','')[:100]}", "WARN")
        else:
            print_status(f"W3: CI 脚本不存在 ({ci_script})", "WARN")

    print_status("W3: ⚠️  未找到构建报告，建议在本地运行 CI 脚本", "WARN")
    print_status(f"    bash ci/cangjie/build_and_test.sh {project_id} {version}", "INFO")
    return False


def check_knowledge_integrity() -> bool:
    """W4: 知识图谱完整性检查

    检查所有 KV 文件与 MD 文件配套、字段完整。
    """
    print_status("W4: 检查知识图谱完整性...", "STEP")

    if not os.path.exists(GRAPH_DIR):
        print_status("  ❌ 知识图谱目录不存在", "ERROR")
        return False

    if not os.path.exists(DOC_DIR):
        print_status("  ❌ 知识文档目录不存在", "ERROR")
        return False

    # 收集 KV 和 MD 文件
    kv_files = set(f.replace(".kv", "") for f in os.listdir(GRAPH_DIR)
                   if f.endswith(".kv") and not f.startswith("_"))
    md_files = set(f.replace(".md", "") for f in os.listdir(DOC_DIR)
                   if f.endswith(".md"))

    # 检查配套
    missing_md = kv_files - md_files
    missing_kv = md_files - kv_files
    orphans = {f for f in kv_files if f.startswith(("_template", "draft"))}

    issues = []
    if missing_md:
        issues.append(f"缺 MD 文件: {', '.join(sorted(missing_md)[:5])}")
    if missing_kv:
        issues.append(f"缺 KV 文件: {', '.join(sorted(missing_kv)[:5])}")

    total_valid = len(kv_files - orphans)
    total_md = len(md_files - orphans)

    print_status(f"  共 {total_valid} 个 KV 条目, {total_md} 个 MD 文档", "INFO")

    if not issues:
        print_status("  ✅ W4 通过: 所有条目配套完整", "OK")
        return True
    else:
        for issue in issues:
            print_status(f"  ⚠️  {issue}", "WARN")
        return False


# ─── W5: 打回重做协议检查 (v2 新增) ──────────────────────────

def check_rework_protocol(project_id: str, version: str) -> bool:
    """W5: 检查打回重做协议是否满足

    要求:
      1. 如果 manifest 中 rework_count > 0，必须有对应的 notes.md 打回记录
      2. 每次重做后质量门禁必须达到 pass（rework 终点）
      3. 打回记录必须包含: 门禁、原因、时间戳

    Returns:
        bool: True 通过, False 不通过
    """
    from .registry import _resolve_project_path
    ver_path = os.path.join(_resolve_project_path(project_id), version)
    manifest_path = os.path.join(ver_path, "manifest.yaml")

    if not os.path.exists(manifest_path):
        print_status("W5: 项目未注册，跳过", "WARN")
        return True

    manifest = load_yaml(manifest_path)
    rework_count = manifest.get("rework_count", 0)
    quality_gates = manifest.get("quality_gates", {})

    print_status(f"W5: 检查打回重做协议... (重做次数: {rework_count})", "STEP")

    issues = []

    # 1. 有重做记录时，检查 notes.md 打回记录
    if rework_count > 0:
        notes_path = os.path.join(ver_path, "notes.md")
        if not os.path.exists(notes_path):
            issues.append("有重做记录但 notes.md 不存在")
        else:
            with open(notes_path, 'r', encoding='utf-8') as f:
                notes_content = f.read()
            if "打回" not in notes_content and "重做" not in notes_content:
                issues.append(f"有 {rework_count} 次重做记录但 notes.md 中无打回标记")

        # 检查 manifest 中的 rework_history
        rework_history = manifest.get("rework_history", [])
        if len(rework_history) < rework_count:
            issues.append(f"rework_history ({len(rework_history)}) 与 rework_count ({rework_count}) 不匹配")

    # 2. 检查最近一次质量门禁状态
    if quality_gates:
        failed_gates = [g for g, s in quality_gates.items() if s == "fail"]
        if failed_gates:
            issues.append(f"仍有门禁未通过: {', '.join(failed_gates)}")
            if rework_count > 0:
                issues.append("重做后门禁仍未通过，需要继续打回或上报主Agent")

    if issues:
        print_status(f"  ⚠️  W5 发现 {len(issues)} 个问题:", "WARN")
        for issue in issues:
            print_status(f"    - {issue}", "WARN")
        print_status("  ❌ W5 未通过，打回协议不完整", "ERROR")
        return False
    else:
        print_status("  ✅ W5 通过: 打回重做协议完整", "OK")
        return True


def run_all_checks(project_id: Optional[str] = None, version: Optional[str] = None, check_rework: bool = True) -> Dict[str, Any]:
    """运行所有 W1-W5 工作流检查"""
    results = {}

    print(format_step("工作流合规检查 W1-W5"))

    results["W1"] = check_git_sync()
    if project_id:
        results["W2"] = check_pr_atomicity(project_id, version or "latest")
        results["W3"] = check_ci_simulation(project_id, version or "latest")
    results["W4"] = check_knowledge_integrity()
    if check_rework and project_id:
        results["W5"] = check_rework_protocol(project_id, version or "latest")

    print(f"\n{'─' * 40}")
    print("  W1-W5 汇总:")
    w1_ok = results.get("W1") in (0, 2)
    w2_ok = results.get("W2", False)
    w3_ok = results.get("W3", False)
    w4_ok = results.get("W4", False)
    w5_ok = results.get("W5", True)
    print(f"    {'✅' if w1_ok else '❌'} W1: 主仓库同步")
    if "W2" in results:
        print(f"    {'✅' if w2_ok else '❌'} W2: PR 原子性")
    if "W3" in results:
        print(f"    {'✅' if w3_ok else '❌'} W3: CI 模拟验证")
    print(f"    {'✅' if w4_ok else '❌'} W4: 知识图谱完整性")
    if "W5" in results:
        print(f"    {'✅' if w5_ok else '❌'} W5: 打回重做协议")
    print(f"{'─' * 40}")

    return results


def cmd_workflow_check(args: List[str]) -> None:
    """CLI 入口: cjc-run.py workflow-check [project] [version] [--skip-rework]"""
    project_id = None
    version = "latest"
    skip_rework = False

    for a in args:
        if a == "--skip-rework":
            skip_rework = True
        elif not a.startswith("--"):
            if project_id is None:
                project_id = a
            else:
                version = a

    run_all_checks(project_id, version, check_rework=not skip_rework)


# 为了兼容 utils 中的 load_yaml 导入
from .io_helpers import load_yaml
