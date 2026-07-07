"""Step 2: 工作流前置检查 + 依赖解析"""

import os
import sys

from ..driver import step
from ..config import CJPM_CMD
from ..utils import print_status, print_handoff, log_json
from ..cmd import run_cmd


@step("Step2")
def _step2_deps(ctx):
    """Step 2: 工作流前置检查 + 依赖解析"""
    project_id = ctx["project_id"]
    version = ctx["version"]
    src_dir = ctx["src_dir"]
    ver_path = ctx["ver_path"]

    # —— W1-W4 前置检查 ——
    try:
        from ..workflow_checks import run_all_checks
        run_all_checks(project_id, version)
    except Exception as e:
        print_status(f"工作流前置检查跳过: {e}", "INFO")

    # —— A4 跨项目知识预加载: 在首次构建前加载相关条目 ——
    try:
        from ..kg_cluster import preload_for_project
        preloaded = preload_for_project(project_id, version=version, top_k=15)
        if preloaded:
            ctx["preloaded_entry_ids"] = [r["id"] for r in preloaded]
    except Exception as e:
        log_json("kg_cluster_warn", {"action": "preload", "project_id": project_id, "error": str(e)})

    print_status("解析 cjpm.toml 依赖...", "STEP")

    check_dirs = [src_dir, ver_path, os.getcwd()]
    cjpm_toml = None
    for d in check_dirs:
        if d and os.path.exists(os.path.join(d, "cjpm.toml")):
            cjpm_toml = os.path.join(d, "cjpm.toml")
            break
    if not cjpm_toml and src_dir and os.path.isdir(src_dir):
        for root, dirs, files in os.walk(src_dir):
            if "cjpm.toml" in files:
                cjpm_toml = os.path.join(root, "cjpm.toml")
                break

    if not cjpm_toml:
        print_status("未找到 cjpm.toml，跳过依赖解析", "WARN")
        return

    result = run_cmd(f"{CJPM_CMD} check", cwd=os.path.dirname(cjpm_toml))
    if result["success"]:
        print_status("依赖状态正常", "OK")
    else:
        print_status("依赖可能存在问题:", "WARN")
        if result["stderr"]:
            print(f"     {result['stderr'][:200]}")
        result2 = run_cmd(f"{CJPM_CMD} update", cwd=os.path.dirname(cjpm_toml))
        if result2["success"]:
            print_status("依赖更新完成", "OK")
        else:
            print_handoff(project_id, version, "Step2", "依赖解析失败", deps=["检查 cjpm.toml 配置"])
            sys.exit(1)
