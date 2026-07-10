"""
cjc/edit_tracker.py — 源码编辑追踪模块
========================================
记录编译过程中 AI 修改了哪些源文件，确保每个修改都可追溯、可复现。

功能:
  1. snapshot()     构建前创建基线指纹（SHA256）
  2. track() / scan() 记录/检测修改过的文件
  3. get_tracked_files() 获取有变更的文件清单（供补丁管线使用）
  4. get_manifest() 获取修改清单（写入 manifest.yaml）

参考: build_in_harmonyos scripts/ohc/edit_tracker.py
"""

import os
import sys
import json
import hashlib
from datetime import datetime

from .utils import print_status, timestamp
from .io_helpers import save_text, load_text
from .cmd import run_cmd
from .config import BUILD_CONTEXT_DIR


_TRACKER_FILE = ".edit-tracker.json"

# 构建产物目录/后缀，基线扫描时跳过
_SKIP_DIRS = {".git", "target", "autom4te.cache", "CMakeFiles",
              "__pycache__", ".libs", ".deps", "build", ".build",
              "node_modules", ".cj_patch_backup"}
_SKIP_SUFFIXES = {".o", ".lo", ".la", ".so", ".a", ".dylib", ".dll",
                  ".pyc", ".pyo", ".gz", ".xz", ".bz2", ".zip",
                  ".tar", ".cjo", ".exe", ".class"}


def _tracker_path(work_dir):
    return os.path.join(work_dir, _TRACKER_FILE)


def _sha256_file(filepath: str) -> None:
    """计算文件的 SHA256 哈希"""
    h = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except (IOError, OSError):
        return ""


def _should_skip(name: str) -> None:
    """判断文件/目录是否应该被跳过"""
    if name in _SKIP_DIRS:
        return True
    ext = os.path.splitext(name)[1].lower()
    if ext in _SKIP_SUFFIXES:
        return True
    if name.startswith("."):
        return True
    return False


def snapshot(work_dir, project_id=None, version=None):
    """构建前创建基线快照
    
    扫描源码目录下所有非产物文件，记录 SHA256 指纹。
    如果是 git 仓库，使用 git ls-files 只追踪已跟踪文件。
    """
    if not work_dir or not os.path.isdir(work_dir):
        print_status("工作目录不存在，跳过基线快照", "WARN")
        return None
    
    tracker = {
        "project": project_id or "",
        "version": version or "",
        "created_at": timestamp(),
        "baseline": {},
        "edited": [],
        "added": [],
        "deleted": [],
    }
    
    # 判断是否是 git 仓库
    git_result = run_cmd("git rev-parse --git-dir", cwd=work_dir, capture=True)
    is_git = git_result["success"]
    
    if is_git:
        # Git 仓库：只追踪已跟踪文件
        result = run_cmd("git ls-files", cwd=work_dir, capture=True)
        tracked = result.get("stdout", "").split("\n") if result["success"] else []
        
        for rel_path in tracked:
            if not rel_path.strip():
                continue
            if _should_skip(os.path.basename(rel_path)):
                continue
            abspath = os.path.join(work_dir, rel_path)
            if os.path.isfile(abspath):
                tracker["baseline"][rel_path] = _sha256_file(abspath)
    else:
        # 非 Git 仓库：递归扫描
        for root, dirs, files in os.walk(work_dir):
            # 过滤跳过目录
            dirs[:] = [d for d in dirs if not _should_skip(d)]
            for fn in files:
                if _should_skip(fn):
                    continue
                rel_path = os.path.relpath(os.path.join(root, fn), work_dir)
                abspath = os.path.join(root, fn)
                tracker["baseline"][rel_path] = _sha256_file(abspath)
    
    # 保存
    os.makedirs(BUILD_CONTEXT_DIR, exist_ok=True)
    tracker_path = os.path.join(BUILD_CONTEXT_DIR, _TRACKER_FILE)
    save_text(tracker_path, json.dumps(tracker, ensure_ascii=False, indent=2))
    
    print_status(f"基线快照完成: {len(tracker['baseline'])} 个文件", "OK")
    return tracker


def track(work_dir, filepath: str, note="") -> None:
    """记录一个文件被编辑
    
    Args:
        work_dir: 工作目录
        filepath: 被编辑的文件路径（相对于 work_dir）
        note: 编辑说明
    """
    tracker_path = _tracker_path(work_dir)
    if not os.path.exists(tracker_path):
        return False
    
    tracker = json.loads(load_text(tracker_path))
    
    rel_path = os.path.relpath(filepath, work_dir) if os.path.isabs(filepath) else filepath
    
    entry = {
        "path": rel_path,
        "timestamp": timestamp(),
        "note": note or "手动编辑",
    }
    
    # 检查是否新文件
    if rel_path not in tracker.get("baseline", {}):
        if rel_path not in tracker.get("added", []):
            tracker.setdefault("added", []).append(entry)
    else:
        # 检查是否已经在 edited 中
        existing = [e for e in tracker.get("edited", []) if e.get("path") == rel_path]
        if existing:
            existing[0]["timestamp"] = timestamp()
            existing[0]["note"] = note or existing[0].get("note", "")
        else:
            tracker.setdefault("edited", []).append(entry)
    
    save_text(tracker_path, json.dumps(tracker, ensure_ascii=False, indent=2))
    return True


def scan(work_dir):
    """扫描检测所有变更的文件
    
    与基线快照比对 SHA256，自动检测：
      - 已修改的文件
      - 新增的文件
      - 删除的文件
    
    Returns:
        dict: {edited: [...], added: [...], deleted: [...]}
    """
    tracker_path = _tracker_path(work_dir)
    if not os.path.exists(tracker_path):
        return {"edited": [], "added": [], "deleted": []}
    
    tracker = json.loads(load_text(tracker_path))
    baseline = tracker.get("baseline", {})
    
    now = timestamp()
    
    # 检测已修改的文件
    edited = []
    for rel_path, old_hash in baseline.items():
        abspath = os.path.join(work_dir, rel_path)
        if os.path.isfile(abspath):
            new_hash = _sha256_file(abspath)
            if new_hash and new_hash != old_hash:
                edited.append({"path": rel_path, "timestamp": now})
    
    # 检测新增的文件
    added = []
    existing_baseline_paths = set(baseline.keys())
    for root, dirs, files in os.walk(work_dir):
        dirs[:] = [d for d in dirs if not _should_skip(d)]
        for fn in files:
            if _should_skip(fn):
                continue
            rel_path = os.path.relpath(os.path.join(root, fn), work_dir)
            if rel_path not in existing_baseline_paths:
                added.append({"path": rel_path, "timestamp": now})
    
    # 检测删除的文件
    deleted = []
    for rel_path in baseline:
        abspath = os.path.join(work_dir, rel_path)
        if not os.path.exists(abspath):
            deleted.append({"path": rel_path, "timestamp": now})
    
    tracker["edited"] = edited
    tracker["added"] = added
    tracker["deleted"] = deleted
    tracker["scanned_at"] = now
    save_text(tracker_path, json.dumps(tracker, ensure_ascii=False, indent=2))
    
    return {"edited": edited, "added": added, "deleted": deleted}


def git_diff(work_dir, base_branch="main"):
    """P3-19: 通过 git diff 检测与基线分支的差异

    相比 scan() 的文件级 SHA256 比对，
    git_diff 能检测: 新增/修改/删除 文件 + 未跟踪文件。

    Returns:
        dict: {modified: [...], added: [...], deleted: [...], untracked: [...]}
    """
    r = run_cmd(["git", "rev-parse", "--show-toplevel"], cwd=work_dir)
    if not r["success"]:
        return {"error": f"不是 git 仓库: {work_dir}"}

    result = {"modified": [], "added": [], "deleted": [], "untracked": []}

    # 已修改但未暂存
    r = run_cmd(["git", "diff", "--name-only", base_branch], cwd=work_dir)
    if r["success"]:
        for line in r["stdout"].strip().split("\n"):
            if line:
                result["modified"].append(line.strip())

    # 新增文件 (相对 base_branch)
    r = run_cmd(["git", "diff", "--name-only", "--diff-filter=A", base_branch], cwd=work_dir)
    if r["success"]:
        for line in r["stdout"].strip().split("\n"):
            if line:
                result["added"].append(line.strip())

    # 删除文件
    r = run_cmd(["git", "diff", "--name-only", "--diff-filter=D", base_branch], cwd=work_dir)
    if r["success"]:
        for line in r["stdout"].strip().split("\n"):
            if line:
                result["deleted"].append(line.strip())

    # 未跟踪文件
    r = run_cmd(["git", "ls-files", "--others", "--exclude-standard"], cwd=work_dir)
    if r["success"]:
        for line in r["stdout"].strip().split("\n"):
            if line:
                result["untracked"].append(line.strip())

    return result


def get_tracked_files(work_dir):
    """获取有变更的文件清单（供补丁管线使用）
    
    Returns:
        list[str]: 所有有变更的文件路径
    """
    result = scan(work_dir)
    files = []
    files.extend(e["path"] for e in result.get("edited", []))
    files.extend(e["path"] for e in result.get("added", []))
    return files


def get_manifest(work_dir):
    """获取修改清单摘要，可写入 manifest.yaml"""
    result = scan(work_dir)
    return {
        "edited_count": len(result.get("edited", [])),
        "added_count": len(result.get("added", [])),
        "deleted_count": len(result.get("deleted", [])),
        "edited_files": [e["path"] for e in result.get("edited", [])],
        "added_files": [e["path"] for e in result.get("added", [])],
    }


def cmd_track(args: list) -> None:
    """CLI 入口: cjc-run.py track <work_dir> [snapshot|scan|status]"""
    if len(args) < 1:
        print("用法: cjc-run.py track <word_dir> [snapshot|scan|status]")
        sys.exit(1)
    
    work_dir = args[0]
    action = args[1] if len(args) > 1 else "status"
    
    if action == "snapshot":
        snapshot(work_dir)
    elif action == "scan":
        result = scan(work_dir)
        edited = result.get("edited", [])
        added = result.get("added", [])
        deleted = result.get("deleted", [])
        print(f"  已修改: {len(edited)} 个文件")
        for e in edited[:5]:
            print(f"    ✏️  {e['path']}")
        print(f"  新增: {len(added)} 个文件")
        for a in added[:5]:
            print(f"    ➕ {a['path']}")
        print(f"  删除: {len(deleted)} 个文件")
        for d in deleted[:5]:
            print(f"    🗑️  {d['path']}")
        if len(edited) > 5 or len(added) > 5:
            print(f"    ... (共 {len(edited) + len(added)} 个变更)")
    elif action == "status":
        result = scan(work_dir)
        print(f"  {{")
        print(f'    "edited_count": {len(result.get("edited", []))},')
        print(f'    "added_count": {len(result.get("added", []))},')
        print(f'    "deleted_count": {len(result.get("deleted", []))}')
        print(f"  }}")
