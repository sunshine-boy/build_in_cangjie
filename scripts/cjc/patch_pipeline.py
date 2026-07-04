"""
cjc/patch_pipeline.py - 补丁管线模块
=====================================
自动生成、管理和应用源码补丁，确保每次构建的修改可追溯、可复现。

核心能力:
  1. refresh-patch --auto  自动比对源码差异生成 .patch 文件
  2. refresh-patch --list   列出当前补丁清单
  3. refresh-patch --apply  在源码目录应用补丁
  4. refresh-patch --check  检查补丁是否可干净应用

设计理念（参考 build_in_harmonyos refresh-patch）：
  - 构建前备份原始源码
  - 构建后 git diff 生成补丁
  - 补丁存入 archives/{project}/{version}/patches/
  - 补丁命名: {序号}-{描述}.patch
"""

import os
import sys
import shutil
import hashlib
from datetime import datetime

from .config import ARCHIVES_DIR, BUILD_CONTEXT_DIR
from .utils import (
    print_status, format_step, timestamp,
    run_cmd, load_yaml, save_yaml, save_text, load_text, log_json,
)
from .registry import _resolve_project_path


# === 常量 ===
PATCHES_DIRNAME = "patches"
BACKUP_DIRNAME = ".cj_patch_backup"
PATCH_INDEX_FILE = "_index.yaml"


# ============================================================
#  核心功能
# ============================================================

def _get_patches_dir(project_path, version):
    """获取补丁目录路径"""
    ver_path = os.path.join(project_path, version)
    patches_dir = os.path.join(ver_path, PATCHES_DIRNAME)
    os.makedirs(patches_dir, exist_ok=True)
    return patches_dir


def _get_backup_dir(project_path, version):
    """获取备份目录路径（用于构建前的源码备份）"""
    ver_path = os.path.join(project_path, version)
    backup_dir = os.path.join(ver_path, BACKUP_DIRNAME)
    return backup_dir


def _load_patch_index(patches_dir):
    """加载补丁索引文件"""
    index_path = os.path.join(patches_dir, PATCH_INDEX_FILE)
    if os.path.exists(index_path):
        return load_yaml(index_path)
    return {"patches": [], "created_at": timestamp(), "updated_at": timestamp()}


def _save_patch_index(patches_dir, index):
    """保存补丁索引文件"""
    index["updated_at"] = timestamp()
    save_yaml(os.path.join(patches_dir, PATCH_INDEX_FILE), index)


def _next_patch_number(patches_dir):
    """生成下一个补丁序号"""
    existing = [f for f in os.listdir(patches_dir)
                if f.endswith(".patch") and f[0].isdigit()]
    if not existing:
        return 1
    numbers = []
    for f in existing:
        try:
            num = int(f.split("-", 1)[0])
            numbers.append(num)
        except (ValueError, IndexError):
            continue
    return (max(numbers) + 1) if numbers else 1


def _compute_sha256(filepath):
    """计算文件的 SHA256 哈希"""
    sha = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            sha.update(chunk)
    return sha.hexdigest()


def backup_source(src_dir, project_path, version):
    """构建前：备份原始源码
    
    将源码目录复制到备份目录，用于后续 diff。
    如果是 git 仓库，只备份已跟踪的文件列表。
    """
    backup_dir = _get_backup_dir(project_path, version)
    
    # 清理旧备份
    if os.path.exists(backup_dir):
        shutil.rmtree(backup_dir)
    
    if not src_dir or not os.path.isdir(src_dir):
        print_status("源码目录不存在，跳过备份", "WARN")
        return False
    
    # 判断是否是 git 仓库
    git_result = run_cmd("git rev-parse --git-dir", cwd=src_dir, capture=True)
    is_git = git_result["success"]
    
    if is_git:
        # Git 仓库：记录当前 HEAD
        head_result = run_cmd("git rev-parse HEAD", cwd=src_dir, capture=True)
        head_commit = head_result.get("stdout", "unknown") if head_result["success"] else "unknown"
        
        # 保存 HEAD 信息到备份目录
        os.makedirs(backup_dir, exist_ok=True)
        save_text(os.path.join(backup_dir, "HEAD_COMMIT"), head_commit)
        
        # 生成跟踪文件清单
        tracked = run_cmd("git ls-files", cwd=src_dir, capture=True)
        save_text(os.path.join(backup_dir, "TRACKED_FILES"), tracked.get("stdout", ""))
        
        # 保存 git diff（未暂存变更）
        dirty = run_cmd("git diff --no-color", cwd=src_dir, capture=True)
        save_text(os.path.join(backup_dir, "DIRTY_DIFF"), dirty.get("stdout", ""))
        
        print_status(f"Git 仓库已备份 (HEAD: {head_commit[:12]})", "OK")
    else:
        # 非 Git 仓库：复制整个源码目录
        print_status(f"备份源码到 {backup_dir}...", "INFO")
        shutil.copytree(src_dir, backup_dir, symlinks=True,
                        ignore=shutil.ignore_patterns('target', '.cj_patch_backup'))
        print_status(f"源码已备份 ({os.path.getsize(backup_dir)} 字节)", "OK")
    
    return True


def generate_patches(src_dir, project_path, version, description=None, auto=True):
    """构建后：自动生成补丁
    
    比对备份源码和当前源码，生成 .patch 文件。
    
    参数:
        src_dir: 源码目录
        project_path: 项目归档路径
        version: 版本号
        description: 补丁描述（可选）
        auto: 是否自动模式
    """
    patches_dir = _get_patches_dir(project_path, version)
    backup_dir = _get_backup_dir(project_path, version)
    
    if not os.path.exists(backup_dir):
        print_status("未找到备份，无法生成补丁", "ERROR")
        return False
    
    if not src_dir or not os.path.isdir(src_dir):
        print_status("源码目录不存在", "ERROR")
        return False
    
    # 判断是否是 git 仓库
    git_result = run_cmd("git rev-parse --git-dir", cwd=src_dir, capture=True)
    is_git = git_result["success"]
    
    if is_git:
        # Git 仓库：使用 git diff 生成补丁
        # 包括未暂存的变更
        diff_cmd = "git diff --no-color"
        if os.path.exists(os.path.join(backup_dir, "HEAD_COMMIT")):
            old_head = load_text(os.path.join(backup_dir, "HEAD_COMMIT")).strip()
            diff_cmd = f"git diff {old_head} --no-color"
        
        diff_result = run_cmd(diff_cmd, cwd=src_dir, capture=True)
        patch_content = diff_result.get("stdout", "")
        
        # 也检查已暂存但未提交的变更
        staged_result = run_cmd("git diff --cached --no-color", cwd=src_dir, capture=True)
        staged_content = staged_result.get("stdout", "")
        
        if staged_content:
            if patch_content:
                patch_content += "\n"
            patch_content += staged_content
    else:
        # 非 Git 仓库：使用 diff 命令
        diff_result = run_cmd(
            f"diff -ruN {backup_dir} {src_dir} "
            f"--exclude=target --exclude=.cj_patch_backup "
            f"2>/dev/null || true",
            capture=True
        )
        patch_content = diff_result.get("stdout", "")
    
    if not patch_content.strip():
        print_status("未检测到源码变更，无需生成补丁", "OK")
        return True
    
    # 生成补丁文件名
    patch_num = _next_patch_number(patches_dir)
    if description:
        safe_desc = description.replace(" ", "_").replace("/", "_")[:40]
        patch_filename = f"{patch_num:03d}-{safe_desc}.patch"
    else:
        now = datetime.now().strftime("%Y%m%d_%H%M%S")
        patch_filename = f"{patch_num:03d}-auto_{now}.patch"
    
    patch_path = os.path.join(patches_dir, patch_filename)
    
    # 写入补丁文件
    patch_header = (
        f"# {project_path} v{version} 补丁 #{patch_num}\n"
        f"# 生成时间: {timestamp()}\n"
        f"# 自动生成: {'yes' if auto else 'no'}\n"
        f"# 描述: {description or '自动补丁'}\n"
    )
    save_text(patch_path, patch_header + "\n" + patch_content)
    
    # 更新补丁索引
    index = _load_patch_index(patches_dir)
    index["patches"].append({
        "number": patch_num,
        "filename": patch_filename,
        "description": description or f"自动补丁 #{patch_num}",
        "generated_at": timestamp(),
        "auto": auto,
        "sha256": _compute_sha256(patch_path),
        "size": os.path.getsize(patch_path),
    })
    _save_patch_index(patches_dir, index)
    
    print_status(f"补丁已生成: {patch_filename} ({os.path.getsize(patch_path)} 字节)", "OK")
    return True


def apply_patches(src_dir, project_path, version, patch_numbers=None):
    """应用补丁到源码目录
    
    参数:
        src_dir: 源码目录
        project_path: 项目路径
        version: 版本号
        patch_numbers: 要应用的补丁编号列表（None = 全部）
    """
    patches_dir = _get_patches_dir(project_path, version)
    index = _load_patch_index(patches_dir)
    
    if not index["patches"]:
        print_status("没有补丁可应用", "INFO")
        return True
    
    # 排序补丁
    all_patches = sorted(index["patches"], key=lambda p: p["number"])
    
    # 过滤
    if patch_numbers:
        patches_to_apply = [p for p in all_patches if p["number"] in patch_numbers]
    else:
        patches_to_apply = all_patches
    
    if not patches_to_apply:
        print_status("没有匹配的补丁可应用", "WARN")
        return True
    
    print_status(f"将应用 {len(patches_to_apply)} 个补丁到 {src_dir}", "STEP")
    
    # 判断是否是 git 仓库
    git_result = run_cmd("git rev-parse --git-dir", cwd=src_dir, capture=True)
    is_git = git_result["success"]
    
    for patch in patches_to_apply:
        patch_path = os.path.join(patches_dir, patch["filename"])
        if not os.path.exists(patch_path):
            print_status(f"补丁文件不存在: {patch['filename']}", "WARN")
            continue
        
        # 验证 SHA256
        actual_sha = _compute_sha256(patch_path)
        expected_sha = patch.get("sha256", "")
        if expected_sha and actual_sha != expected_sha:
            print_status(f"补丁校验失败: {patch['filename']} (SHA256 不匹配)", "ERROR")
            return False
        
        if is_git:
            apply_cmd = f"git apply --index {patch_path}"
        else:
            apply_cmd = f"patch -p1 < {patch_path}"
        
        result = run_cmd(apply_cmd, cwd=src_dir, capture=True)
        
        if result["success"]:
            print_status(f"✅  补丁 {patch['number']:03d}: {patch.get('description', '')}", "OK")
        else:
            print_status(f"❌  补丁 {patch['number']:03d} 应用失败: {result['stderr']}", "ERROR")
            
            if is_git:
                # 尝试 git apply --reject
                run_cmd(["git", "apply", "--reject", patch_path], cwd=src_dir, capture=True)
                print_status("已尝试 --reject 模式，请手动检查 .rej 文件", "WARN")
            
            return False
    
    print_status("补丁全部应用完成", "OK")
    return True


def check_patches(project_path, version):
    """检查补丁状态
    
    返回补丁清单及校验状态。
    """
    patches_dir = _get_patches_dir(project_path, version)
    index = _load_patch_index(patches_dir)
    
    if not index["patches"]:
        print_status("没有补丁", "INFO")
        return {"count": 0, "patches": []}
    
    print(f"\n{'=' * 60}")
    print(f"  补丁清单: {os.path.basename(project_path)} v{version}")
    print(f"{'=' * 60}")
    
    results = []
    for p in sorted(index["patches"], key=lambda x: x["number"]):
        patch_path = os.path.join(patches_dir, p["filename"])
        exists = os.path.exists(patch_path)
        sha_ok = False
        if exists:
            sha_ok = _compute_sha256(patch_path) == p.get("sha256", "")
        
        icon = "✅" if (exists and sha_ok) else ("⚠️" if exists else "❌")
        auto_tag = " [auto]" if p.get("auto") else ""
        print(f"  {icon}  #{p['number']:03d} {p.get('description', '')}{auto_tag}")
        print(f"       {p['filename']} ({p.get('size', 0)} bytes)")
        if not exists:
            print(f"       文件缺失！")
        elif not sha_ok:
            print(f"       SHA256 校验失败！")
        
        results.append({
            "number": p["number"],
            "filename": p["filename"],
            "description": p.get("description", ""),
            "exists": exists,
            "sha256_ok": sha_ok,
            "size": p.get("size", 0),
            "generated_at": p.get("generated_at", ""),
        })
    
    count = len(results)
    ok = sum(1 for r in results if r["exists"] and r["sha256_ok"])
    print(f"\n  共 {count} 个补丁，{ok} 个正常，{count - ok} 个异常")
    
    return {"count": count, "patches": results}


def list_patches(project_path, version):
    """列出所有补丁（简要）"""
    patches_dir = _get_patches_dir(project_path, version)
    index = _load_patch_index(patches_dir)
    return index["patches"]


# ─── F5 补丁冲突检测 ──────────────────────────────────────

def detect_patch_conflicts(project_path, version):
    """检测补丁间是否存在文件冲突

    解析每个 .patch 文件中的 diff 头, 提取被修改的源文件路径。
    检测同一文件被多个补丁修改的情况。

    返回:
        dict: {
            "conflicts": [{"file": "src/main.cj", "patches": [1, 3], "patch_names": [...]}, ...],
            "all_files": {"patch_001": ["src/a.cj"], "patch_002": ["src/b.cj"]},
            "total_patches": 3,
            "conflict_count": 1,
            "has_conflicts": True,
        }
    """
    import re
    patches_dir = _get_patches_dir(project_path, version)
    index = _load_patch_index(patches_dir)
    patches = index.get("patches", [])

    if not patches:
        return {"total_patches": 0, "conflicts": [], "conflict_count": 0,
                "has_conflicts": False, "all_files": {}}

    # 解析每个补丁中被修改的文件
    all_files = {}
    for p in patches:
        num = p["number"]
        fname = p["filename"]
        fpath = os.path.join(patches_dir, fname)
        files_in_patch = []
        if os.path.exists(fpath):
            try:
                with open(fpath, 'r', encoding='utf-8') as fh:
                    content = fh.read()
                # diff 格式: --- a/path/file  +++ b/path/file
                for m in re.finditer(r'^\+\+\+\s+b?/(.+)$', content, re.MULTILINE):
                    files_in_patch.append(m.group(1).strip())
            except (OSError, ValueError) as e:
                log_json("patch_warn", {"action": "parse_patch_files", "patch": num, "file": fpath, "error": str(e)})
        key = f"patch_{num:03d}"
        all_files[key] = files_in_patch

    # 检测冲突: 同一文件被多个补丁修改
    file_patches = {}
    for key, files in all_files.items():
        for f in files:
            file_patches.setdefault(f, []).append(key)

    conflicts = []
    for fpath, patch_keys in sorted(file_patches.items()):
        if len(patch_keys) > 1:
            patch_numbers = [int(k.split("_")[1]) for k in patch_keys]
            patch_names = []
            for p in patches:
                if p["number"] in patch_numbers:
                    patch_names.append(f"#{p['number']:03d} {p.get('description', '')[:30]}")
            conflicts.append({
                "file": fpath,
                "patches": sorted(patch_numbers),
                "patch_names": patch_names,
            })

    return {
        "total_patches": len(patches),
        "conflicts": conflicts,
        "conflict_count": len(conflicts),
        "has_conflicts": len(conflicts) > 0,
        "all_files": all_files,
    }


def cmd_patch_conflicts(args):
    """CLI: cjc-run.py refresh-patch --conflicts <project> [version]"""
    if not args:
        print("用法: cjc-run.py refresh-patch --conflicts <project> [version]")
        return

    project_id = args[0]
    version = args[1] if len(args) > 1 else "latest"
    project_path = _resolve_project_path(project_id)

    result = detect_patch_conflicts(project_path, version)

    print(format_step("补丁冲突检测"))
    print(f"  项目: {project_id} v{version}")
    print(f"  总补丁: {result['total_patches']}")

    if not result["has_conflicts"]:
        print_status("无冲突发现 ✅", "OK")
        return

    print_status(f"发现 {result['conflict_count']} 个冲突文件", "WARN")
    print()
    for c in result["conflicts"]:
        print(f"  ⚠️  {c['file']}")
        for pn in c["patch_names"]:
            print(f"     {pn}")
        print()

    return result


# ============================================================
#  CLI 入口
# ============================================================

def cmd_refresh_patch(args):
    """CLI 入口: cjc-run.py refresh-patch <project> <version> [--auto] [--list] [--apply] [--check]
    
    用法:
      cjc-run.py refresh-patch <project> <version> --auto      自动生成补丁
      cjc-run.py refresh-patch <project> <version> --list       列出补丁
      cjc-run.py refresh-patch <project> <version> --apply      应用补丁到源码
      cjc-run.py refresh-patch <project> <version> --check      检查补丁状态
      cjc-run.py refresh-patch <project> <version> --conflicts  检测补丁冲突 (F5)
      cjc-run.py refresh-patch <project> <version> --desc=...   指定补丁描述（与 --auto 同用）
    """
    if not args:
        print("用法: cjc-run.py refresh-patch <project> [version] [--auto|--list|--apply|--check|--conflicts]")
        print("")
        print("命令:")
        print("  cjc-run.py refresh-patch <project> <version> --auto         自动生成补丁")
        print("  cjc-run.py refresh-patch <project> <version> --list         列出补丁")
        print("  cjc-run.py refresh-patch <project> <version> --apply        应用补丁到源码")
        print("  cjc-run.py refresh-patch <project> <version> --check        检查补丁状态")
        print("  cjc-run.py refresh-patch <project> <version> --conflicts    检测补丁冲突 (F5)")
        print("  cjc-run.py refresh-patch <project> <version> --desc=...     指定补丁描述")
        sys.exit(1)
    
    project_id = args[0]
    version = "latest"
    mode = "auto"
    description = None
    
    for a in args[1:]:
        if a.startswith("--desc="):
            description = a.split("=", 1)[1]
        elif a == "--list":
            mode = "list"
        elif a == "--apply":
            mode = "apply"
        elif a == "--check":
            mode = "check"
        elif a == "--auto":
            mode = "auto"
        elif not a.startswith("--"):
            version = a
    
    project_path = _resolve_project_path(project_id)
    ver_path = os.path.join(project_path, version)
    
    if not os.path.exists(ver_path):
        print_status(f"项目不存在: {project_id} v{version}", "ERROR")
        print("  请先运行: cjc-run.py init {project_id} {version}")
        sys.exit(1)
    
    manifest_path = os.path.join(ver_path, "manifest.yaml")
    if not os.path.exists(manifest_path):
        print_status(f"项目未注册: {project_id} v{version}", "ERROR")
        sys.exit(1)
    
    manifest = load_yaml(manifest_path)
    src_dir = manifest.get("build_config", {}).get("src_dir", "")
    
    if mode == "auto":
        print(format_step("补丁管线: 自动生成"))
        if not src_dir:
            print_status("未指定源码目录，请先配置 src_dir", "ERROR")
            sys.exit(1)
        generate_patches(src_dir, project_path, version, description=description, auto=True)
    
    elif mode == "list":
        print(format_step("补丁管线: 列出补丁"))
        patches = list_patches(project_path, version)
        if patches:
            for p in patches:
                auto_tag = " [auto]" if p.get("auto") else ""
                print(f"  #{p['number']:03d} {p.get('description', '')}{auto_tag}")
        else:
            print_status("没有补丁", "INFO")
    
    elif mode == "apply":
        print(format_step("补丁管线: 应用补丁"))
        if not src_dir:
            print_status("未指定源码目录", "ERROR")
            sys.exit(1)
        apply_patches(src_dir, project_path, version)
    
    elif mode == "check":
        print(format_step("补丁管线: 状态检查"))
        check_patches(project_path, version)
