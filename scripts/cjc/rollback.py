"""
cjc/rollback.py — F6 一键回滚
================================
从构建备份恢复源码和 manifest 状态。

用法:
  cjc-run.py rollback <project> [version]   回滚到上次构建前状态
  cjc-run.py rollback <project> --list      列出可回滚的快照
"""

import os
import sys
import shutil

from .config import ARCHIVES_DIR
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import load_yaml, save_yaml


def _list_snapshots(project_id: str, version="latest") -> None:
    """列出可回滚的快照"""
    from .registry import _resolve_project_path
    from .patch_pipeline import _get_backup_dir

    pp = _resolve_project_path(project_id)
    try:
        if version == "latest":
            versions = sorted([d for d in os.listdir(pp) if os.path.isdir(os.path.join(pp, d))], reverse=True)
            version = versions[0] if versions else "latest"
    except Exception as e:
        log_json("rollback_warn", {"action": "resolve_latest_version", "project": project_id, "error": str(e)})

    ver_path = os.path.join(pp, version)
    if not os.path.isdir(ver_path):
        return {"version": version, "has_backup": False, "has_patches": False, "error": "版本目录不存在"}

    backup_dir = _get_backup_dir(pp, version)
    patches_dir = os.path.join(ver_path, "patches")
    manifest_path = os.path.join(ver_path, "manifest.yaml")
    manifest = load_yaml(manifest_path) if os.path.exists(manifest_path) else {}

    return {
        "version": version,
        "has_backup": os.path.isdir(backup_dir),
        "has_patches": os.path.isdir(patches_dir) and len(os.listdir(patches_dir)) > 0,
        "build_status": manifest.get("build_status", "unknown"),
        "manifest_path": manifest_path,
        "backup_dir": backup_dir,
    }


def _do_rollback(snapshot):
    """执行回滚操作"""
    backup_dir = snapshot.get("backup_dir")
    ver_path = os.path.dirname(snapshot.get("manifest_path", ""))

    if not backup_dir or not os.path.isdir(backup_dir):
        print_status("无可用备份快照", "ERROR")
        return False

    print_status("恢复源码...", "STEP")
    # 备份目录结构: .cj_patch_backup/HEAD_COMMIT, TRACKED_FILES, DIRTY_DIFF
    # 对于 git 仓库, 用 git checkout 恢复
    head_file = os.path.join(backup_dir, "HEAD_COMMIT")
    tracked_file = os.path.join(backup_dir, "TRACKED_FILES")

    src_dir = os.path.join(ver_path, "src")
    if os.path.isdir(src_dir) and os.path.exists(os.path.join(src_dir, ".git")):
        # Git 仓库: 从 HEAD 恢复
        if os.path.exists(head_file):
            head_commit = open(head_file).read().strip()
            if head_commit and head_commit != "unknown":
                from .cmd import run_cmd
                # P2-3: 拆成两条命令, 避免 && 被 shlex.split 当参数传给 git
                run_cmd(["git", "checkout", "--", "."], cwd=src_dir)
                result = run_cmd(["git", "clean", "-fd"], cwd=src_dir)
                if not result["success"]:
                    print_status(f"git 恢复失败: {result['stderr']}", "WARN")
        print_status(f"源码已通过 git 恢复", "OK")
    else:
        # 非 git 仓库: 从备份目录复制
        if os.path.isdir(backup_dir):
            for item in os.listdir(backup_dir):
                if item.startswith("."):
                    continue
                s = os.path.join(backup_dir, item)
                d = os.path.join(ver_path, item)
                if os.path.isdir(s):
                    if os.path.exists(d):
                        shutil.rmtree(d)
                    shutil.copytree(s, d)
                else:
                    shutil.copy2(s, d)
            print_status("源码已从备份恢复", "OK")

    # 重置 manifest 状态
    print_status("重置构建状态...", "STEP")
    mf_path = snapshot.get("manifest_path")
    if os.path.exists(mf_path):
        manifest = load_yaml(mf_path)
        old_status = manifest.get("build_status", "?")
        from .build_state import transition as _transition, BuildState as _BuildState
        # rollback 回 registered 是终态兜底; building 中回滚需 force (会丢上下文)
        _transition(manifest, _BuildState.REGISTERED, force=True)
        manifest["last_rollback"] = timestamp()
        # transition 已设 previous_status (首次), 此处保留原 old_status 显式记录供追朔
        manifest["previous_status"] = old_status
        save_yaml(mf_path, manifest)
        print_status(f"构建状态: {old_status} → registered", "OK")

    # 清理增量缓存
    from .config import INCREMENTAL_DIR
    inc_path = os.path.join(INCREMENTAL_DIR,
                            os.path.basename(os.path.dirname(ver_path)).replace("/", "_"),
                            snapshot["version"])
    if os.path.isdir(inc_path):
        shutil.rmtree(inc_path, ignore_errors=True)
        print_status("增量缓存已清理", "OK")

    return True


def cmd_rollback(args: list) -> None:
    """CLI: cjc-run.py rollback <project> [version] [--list]

    用法:
      cjc-run.py rollback <project> [version]   回滚到上次构建前
      cjc-run.py rollback <project> --list      查看可回滚快照
    """
    if not args:
        print("用法: cjc-run.py rollback <project> [version] [--list]")
        print()
        print("示例:")
        print("  cjc-run.py rollback h/hello4cj           回滚最新版本")
        print("  cjc-run.py rollback h/hello4cj 1.0.0     回滚指定版本")
        print("  cjc-run.py rollback h/hello4cj --list    查看快照信息")
        return

    project_id = args[0]
    version = "latest"
    list_mode = False

    for a in args[1:]:
        if a == "--list":
            list_mode = True
        elif not a.startswith("--"):
            version = a

    snapshot = _list_snapshots(project_id, version)

    if list_mode:
        print(format_step(f"回滚快照: {project_id}"))
        print(f"  版本:     {snapshot['version']}")
        print(f"  备份:     {'✅ 存在' if snapshot.get('has_backup') else '❌ 不存在'}")
        print(f"  补丁:     {'✅ 存在' if snapshot.get('has_patches') else '⬚ 无'}")
        print(f"  状态:     {snapshot.get('build_status', '?')}")
        print(f"  命令:     cjc-run.py rollback {project_id} {snapshot['version']}")
        return

    print(format_step(f"一键回滚: {project_id} v{snapshot['version']}"))
    print(f"  状态: {snapshot.get('build_status', '?')}")
    print(f"  备份: {'✅' if snapshot.get('has_backup') else '❌'}")

    if not snapshot.get("has_backup"):
        print_status("无可回滚的备份快照", "ERROR")
        print("  提示: 需要先成功执行一次构建(Step1 会自动备份)", "INFO")
        return

    # 确认回滚
    confirm = input(f"\n  ⚠️  确认回滚 {project_id} v{snapshot['version']}? (y/N): ").strip().lower()
    if confirm != "y":
        print_status("已取消", "INFO")
        return

    success = _do_rollback(snapshot)
    if success:
        print(f"\n{'═' * 50}")
        print_status("回滚完成", "OK")
        print(f"  项目: {project_id} v{snapshot['version']}")
        print(f"  使用: cjc-run.py build {project_id} {snapshot['version']}")
        print(f"{'═' * 50}")
    else:
        print_status("回滚失败", "ERROR")
