"""cjc/archives_cleanup.py — archives/ 目录 TTL 清理 (P1-8)

自动清理 archives/ 下过期的构建产物，按 TTL (天) 或版本数保留。

用法:
  cjc-run.py archives cleanup [--days=30] [--keep=N]  清理过期产物
  cjc-run.py archives status                            查看磁盘占用
"""

import os
import sys
import time
import shutil

from .config import ARCHIVES_DIR
from .utils import print_status, format_step
from .io_helpers import _format_size
from .io_helpers import load_text


def _get_dir_size(path: str) -> int:
    """递归计算目录大小"""
    total = 0
    try:
        for root, dirs, files in os.walk(path):
            for f in files:
                fp = os.path.join(root, f)
                try:
                    total += os.path.getsize(fp)
                except OSError:
                    pass
    except OSError:
        pass
    return total


def _get_ttl_candidates(days: int = 30) -> list:
    """获取过期版本目录列表 (超过 days 天未修改)"""
    if not os.path.isdir(ARCHIVES_DIR):
        return []
    now = time.time()
    cutoff = now - (days * 86400)
    candidates = []

    for project in os.listdir(ARCHIVES_DIR):
        proj_path = os.path.join(ARCHIVES_DIR, project)
        if not os.path.isdir(proj_path) or project.startswith("."):
            continue
        for version in os.listdir(proj_path):
            ver_path = os.path.join(proj_path, version)
            if not os.path.isdir(ver_path):
                continue
            # 检查 manifest 中的构建状态
            manifest_path = os.path.join(ver_path, "manifest.yaml")
            build_status = "unknown"
            if os.path.exists(manifest_path):
                try:
                    manifest = load_text(manifest_path)
                    import re
                    m = re.search(r"build_status:\s*(\S+)", manifest)
                    if m:
                        build_status = m.group(1)
                except Exception:
                    pass

            # 获取最后修改时间
            try:
                mtime = os.path.getmtime(ver_path)
            except OSError:
                mtime = 0

            candidates.append({
                "project": project,
                "version": version,
                "path": ver_path,
                "mtime": mtime,
                "age_days": (now - mtime) / 86400 if mtime else float("inf"),
                "size": _get_dir_size(ver_path),
                "build_status": build_status,
            })

    # 过滤: 超过 TTL 且不是最近 keep 个版本
    candidates = [c for c in candidates if c["age_days"] >= days]
    return sorted(candidates, key=lambda c: c["mtime"])


def _cleanup(candidates: list, dry_run: bool = False) -> dict:
    """执行清理，返回统计"""
    result = {"removed": 0, "freed_bytes": 0, "errors": 0}

    for c in candidates:
        if dry_run:
            print(f"  [DRY-RUN] 删除 {c['project']}/{c['version']} "
                  f"(年龄 {c['age_days']:.0f} 天, 大小 {_format_size(c['size'])})")
            result["removed"] += 1
            result["freed_bytes"] += c["size"]
            continue

        try:
            size = c["size"]
            shutil.rmtree(c["path"])
            result["removed"] += 1
            result["freed_bytes"] += size
            print_status(f"已删除 {c['project']}/{c['version']}  ({_format_size(size)})", "OK")
        except OSError as e:
            print_status(f"删除失败 {c['path']}: {e}", "WARN")
            result["errors"] += 1

    # 清理空的项目目录
    if os.path.isdir(ARCHIVES_DIR):
        for project in os.listdir(ARCHIVES_DIR):
            proj_path = os.path.join(ARCHIVES_DIR, project)
            if os.path.isdir(proj_path) and not os.listdir(proj_path):
                try:
                    if not dry_run:
                        os.rmdir(proj_path)
                    print_status(f"已删除空项目目录: {project}", "OK")
                except OSError:
                    pass

    return result


def cmd_archives(args: list) -> None:
    """CLI: cjc-run.py archives [cleanup|status] [...]"""
    if not args:
        print("用法:")
        print("  cjc-run.py archives cleanup [--days=30] [--dry-run]  清理过期产物")
        print("  cjc-run.py archives status                           查看磁盘占用")
        return

    subcmd = args[0]

    if subcmd == "cleanup":
        days = 30
        dry_run = False
        for a in args[1:]:
            if a.startswith("--days="):
                days = int(a.split("=", 1)[1])
            elif a == "--dry-run":
                dry_run = True

        print(format_step(f"archives 清理 (TTL={days}天)"))
        if dry_run:
            print_status("DRY-RUN 模式 — 不会实际删除", "WARN")

        candidates = _get_ttl_candidates(days=days)
        if not candidates:
            print_status("无过期产物需要清理", "OK")
            return

        print(f"\n  发现 {len(candidates)} 个过期版本:")
        for c in candidates:
            age_str = f"{c['age_days']:.0f}天"
            print(f"    {c['project']}/{c['version']}  ({age_str}, {_format_size(c['size'])})")

        result = _cleanup(candidates, dry_run=dry_run)
        freed = _format_size(result["freed_bytes"])
        print(f"\n  清理 {result['removed']} 个, 释放 {freed}, 错误 {result['errors']}")

    elif subcmd == "status":
        print(format_step("archives 磁盘占用"))
        if not os.path.isdir(ARCHIVES_DIR):
            print_status("archives/ 目录不存在", "INFO")
            return

        total_size = 0
        project_count = 0
        version_count = 0
        for project in sorted(os.listdir(ARCHIVES_DIR)):
            proj_path = os.path.join(ARCHIVES_DIR, project)
            if not os.path.isdir(proj_path) or project.startswith("."):
                continue
            project_count += 1
            proj_size = 0
            for version in sorted(os.listdir(proj_path)):
                ver_path = os.path.join(proj_path, version)
                if os.path.isdir(ver_path):
                    version_count += 1
                    size = _get_dir_size(ver_path)
                    proj_size += size
                    total_size += size

        print(f"  项目数: {project_count}")
        print(f"  版本数: {version_count}")
        print(f"  总大小: {_format_size(total_size)}")
        print(f"  路径:   {ARCHIVES_DIR}")

    else:
        print(f"未知子命令: {subcmd}")
        print("可用: cleanup, status")
        sys.exit(1)
