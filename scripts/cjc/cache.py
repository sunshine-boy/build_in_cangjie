"""
cjc/cache.py - 构建缓存与增量构建哈希管理 (核心)
==================================================

从 driver.py 拆出, 再经 P3-4 拆分:
  核心 (本文件):   步骤级增量哈希 + 源码级构建缓存
  incremental_cache.py: C4 文件级+符号级增量构建
  remote_cache.py:     C1 远程构建缓存

边界契约 (P6 审查更正): 本模块**不**做 re-export 转发。下游应直指真实模块:
  from .incremental_cache import compute_file_hashes   # 而非 from .cache
  from .remote_cache     import push_remote_cache       # 而非 from .cache
本模块仅提供: step_incremental_hash / check_step_incremental / save_step_incremental
             compute_src_hash / check_cache / save_cache
"""

import os
import json
import hashlib

from .config import ARCHIVES_DIR, CACHE_DIR, INCREMENTAL_DIR
from .utils import timestamp, print_status, log_json
from .io_helpers import save_text, load_text


# === 缓存目录 ===


# ================================================================
#  步骤级增量哈希 (细粒度: 单步骤是否需重新执行)
# ================================================================

def step_incremental_hash(step_key: str, src_dir: str, project_id: str, version: str) -> None:
    """计算单步骤的增量哈希 (用于判断该步骤是否需要重新执行)

    返回: (hash_string, cache_path)
    """
    inc_path = os.path.join(INCREMENTAL_DIR, project_id.replace('/', '_'), version)
    os.makedirs(inc_path, exist_ok=True)
    cache_file = os.path.join(inc_path, f"{step_key}.hash")

    hasher = hashlib.sha256()
    hasher.update(step_key.encode())

    if src_dir and os.path.isdir(src_dir):
        if step_key in ("Step4", "Step5", "Step6", "Step7"):
            for root, dirs, files in os.walk(src_dir):
                dirs[:] = [d for d in dirs if not d.startswith('.') and d != 'target']
                for f in sorted(files):
                    if f.endswith(('.cj', '.toml', '.cangjie')):
                        fp = os.path.join(root, f)
                        try:
                            with open(fp, 'rb') as fh:
                                for chunk in iter(lambda: fh.read(8192), b''):
                                    hasher.update(chunk)
                        except OSError as e:
                            log_json("cache_warn", {"action": "step_hash_read", "step": step_key, "file": fp, "error": str(e)})
        elif step_key == "Step2":
            for name in ("cjpm.toml", "cjpm.lock"):
                fp = os.path.join(src_dir, name)
                if os.path.exists(fp):
                    try:
                        with open(fp, 'rb') as fh:
                            hasher.update(fh.read())
                    except OSError as e:
                        log_json("cache_warn", {"action": "step_hash_read", "step": step_key, "file": fp, "error": str(e)})
        elif step_key in ("Step8", "Step9"):
            target = os.path.join(src_dir, "target")
            if os.path.isdir(target):
                for root, dirs, files in os.walk(target):
                    for f in sorted(files):
                        if not f.endswith(('.o', '.d', '.tmp')):
                            fp = os.path.join(root, f)
                            try:
                                with open(fp, 'rb') as fh:
                                    hasher.update(fh.read())
                            except OSError as e:
                                log_json("cache_warn", {"action": "step_hash_read", "step": step_key, "file": fp, "error": str(e)})

    return hasher.hexdigest(), cache_file


def check_step_incremental(step_key: str, src_dir: str, project_id: str, version: str) -> None:
    """检查步骤是否可以跳过 (增量构建)"""
    current_hash, cache_file = step_incremental_hash(step_key, src_dir, project_id, version)
    if os.path.exists(cache_file):
        try:
            cached_hash = load_text(cache_file).strip()
            if cached_hash == current_hash:
                return True
        except OSError as e:
            log_json("cache_warn", {"action": "step_hash_check", "step": step_key, "error": str(e)})
    return False


def save_step_incremental(step_key: str, src_dir: str, project_id: str, version: str) -> None:
    """保存步骤哈希 (标记已完成)"""
    current_hash, cache_file = step_incremental_hash(step_key, src_dir, project_id, version)
    try:
        save_text(cache_file, current_hash)
    except OSError as e:
        log_json("cache_warn", {"action": "step_hash_save", "step": step_key, "error": str(e)})


# ================================================================
#  源码级构建缓存 (整体跳过 Step4)
# ================================================================

def compute_src_hash(src_dir: str) -> str:
    """计算源码目录的快速哈希 (仅 .cj/.toml 文件)"""
    if not src_dir or not os.path.isdir(src_dir):
        return None
    hasher = hashlib.sha256()
    for root, dirs, files in os.walk(src_dir):
        dirs[:] = [d for d in dirs if not d.startswith('.') and d not in ('target', '__pycache__', 'node_modules')]
        for f in sorted(files):
            if f.endswith(('.cj', '.toml', '.cangjie')):
                fpath = os.path.join(root, f)
                try:
                    hasher.update(fpath.encode())
                    with open(fpath, 'rb') as fh:
                        for chunk in iter(lambda: fh.read(8192), b''):
                            hasher.update(chunk)
                except OSError as e:
                    log_json("cache_warn", {"action": "src_hash_read", "file": fpath, "error": str(e)})
    return hasher.hexdigest()


def check_cache(project_id: str, version: str, src_dir: str) -> None:
    """检查是否有可用构建缓存"""
    cache_path = os.path.join(CACHE_DIR, project_id.replace('/', '_'), version)
    cache_file = os.path.join(cache_path, "cache.json")
    if not os.path.exists(cache_file):
        return None
    try:
        cache = json.loads(load_text(cache_file))
        current_hash = compute_src_hash(src_dir)
        if current_hash and cache.get("src_hash") == current_hash:
            return cache
    except OSError as e:
        log_json("cache_warn", {"action": "check_cache", "project": project_id, "version": version, "error": str(e)})
    return None


def save_cache(project_id: str, version: str, src_dir: str, ctx: dict) -> None:
    """保存构建缓存"""
    cache_path = os.path.join(CACHE_DIR, project_id.replace('/', '_'), version)
    os.makedirs(cache_path, exist_ok=True)
    cache = {
        "project_id": project_id,
        "version": version,
        "src_hash": compute_src_hash(src_dir),
        "cached_at": timestamp(),
        "build_status": ctx["manifest"].get("build_status", "unknown"),
    }
    save_text(os.path.join(cache_path, "cache.json"), json.dumps(cache, indent=2))
    print_status("构建缓存已保存", "OK")
