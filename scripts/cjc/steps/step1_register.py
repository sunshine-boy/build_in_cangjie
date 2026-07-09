"""Step 1: 项目注册 + 源码获取 + 备份 + 补丁应用 + Skills注入 + 编辑追踪"""

import os
import sys

from ..driver import step
from ..config import CJPM_CMD
from ..utils import print_status
from ..cmd import run_cmd


@step("Step1")
def _step1_register(ctx):
    """Step 1: 项目注册 + 源码获取 + 备份 + 补丁应用 + Skills注入 + 编辑追踪"""
    print_status("检查项目注册状态...", "INFO")

    ver_path = ctx["ver_path"]
    if not os.path.exists(ver_path):
        print_status("项目未注册，请先运行 cjc-run.py init", "ERROR")
        sys.exit(1)

    # —— 1a. 源码获取 ——
    src_dir = ctx["src_dir"]
    repo_url = ctx["repo_url"]
    if repo_url:
        clone_dir = os.path.join(ver_path, "src")
        if not os.path.exists(clone_dir):
            print_status(f"克隆源码: {repo_url}", "STEP")
            result = run_cmd(["git", "clone", repo_url, clone_dir])
            if result["success"]:
                print_status("源码获取完成", "OK")
                ctx["manifest"]["build_config"]["src_dir"] = clone_dir
                ctx["src_dir"] = src_dir = clone_dir
            else:
                print_status(f"克隆失败: {result['stderr']}", "WARN")
        else:
            print_status("源码目录已存在，执行 git pull", "INFO")
            run_cmd(["git", "-C", clone_dir, "pull"])

    # —— 1a.5 HarmonyOS 项目自动适配注入 ——
    if src_dir and os.path.isdir(src_dir):
        try:
            from ..harmonyos_adapter import auto_adapt
            from ..io_helpers import save_yaml
            adapt_result = auto_adapt(
                ver_path, ctx["project_id"], version, ctx["manifest"],
                save_manifest=save_yaml,
            )
            if adapt_result.get("adapted"):
                # 更新 ctx 中的 src_dir 为仓颉源码目录
                new_src = adapt_result.get("src_dir")
                if new_src and new_src != src_dir:
                    print_status(f"HarmonyOS 仓颉源码目录: {new_src}", "OK")
                    ctx["src_dir"] = src_dir = new_src
                    ctx["manifest"]["build_config"]["src_dir"] = new_src
                mod_count = len(adapt_result.get("modules", []))
                print_status(f"HarmonyOS 适配完成: {mod_count} 个模块", "OK")
            else:
                warnings = adapt_result.get("warnings", [])
                if warnings:
                    for w in warnings:
                        print_status(f"  适配提示: {w}", "INFO")
        except Exception as e:
            print_status(f"HarmonyOS 适配注入失败 (非阻塞): {e}", "WARN")

    # —— 1b. 备份源码 ——
    project_path = ctx["project_path"]
    version = ctx["version"]
    if src_dir and os.path.isdir(src_dir):
        print_status("备份源码（补丁管线基线）...", "INFO")
        try:
            from ..patch_pipeline import backup_source
            backup_source(src_dir, project_path, version)
            print_status("源码备份完成", "OK")
        except Exception as e:
            print_status(f"源码备份失败: {e} (非阻塞)", "WARN")

    # —— 1c. 自动应用历史补丁 ——
    patches_dir = os.path.join(ver_path, "patches")
    if os.path.isdir(patches_dir):
        patch_files = [f for f in os.listdir(patches_dir) if f.endswith('.patch')]
        if patch_files:
            print_status(f"检测到 {len(patch_files)} 个历史补丁，自动应用...", "STEP")
            try:
                from ..patch_pipeline import apply_patches, check_patches
                check_patches(project_path, version)
                ok = apply_patches(src_dir, project_path, version)
                if not ok:
                    print_status("补丁应用失败，可能源码已变更", "WARN")
                    print_status("请运行 cjc-run.py refresh-patch <project> --check 检查", "INFO")
                else:
                    print_status("历史补丁全部应用", "OK")
            except Exception as e:
                print_status(f"补丁应用失败: {e} (非阻塞)", "WARN")

    # —— 1d. 注入 CangjieSkills ——
    project_id = ctx["project_id"]
    try:
        from ..skills_manager import inject_skills_to_project
        inject_skills_to_project(project_id, version, step_name="Step1")
    except Exception as e:
        print_status(f"skills_manager 注入失败 (不影响构建): {e}", "WARN")

    # —— 1e. 编辑追踪基线快照 ——
    if src_dir and os.path.isdir(src_dir):
        try:
            from ..edit_tracker import snapshot
            snapshot(src_dir, project_id, version)
            print_status("编辑追踪基线已建立", "OK")
        except Exception as e:
            print_status(f"编辑追踪快照失败: {e} (非阻塞)", "WARN")

    print_status("项目注册信息确认完成", "OK")
