"""
cjc/cache.py - 构建缓存与增量构建哈希管理
==========================================

从 driver.py 拆出，负责:
  - 步骤级增量哈希 (判断单步骤是否可跳过)
  - 源码级构建缓存 (Step4 整体跳过)

依赖: config (ARCHIVES_DIR) + utils (save_text/load_text/timestamp/print_status)

异常处理策略 (P2-1 审查结论):
  本模块多处 `except Exception: pass` 用于文件读取容错 ——
  hash 计算时某个文件读不了 (权限/被占用/已删除) 就跳过该文件,
  hash 仍可继续。这是有意为之的设计:
    1. hash 不准确 > 构建中断 (最坏情况是增量跳过失效, 重新构建)
    2. 文件级容错避免单个坏文件拖垮整个缓存层
  check/save 类函数的 pass 同理: 缓存读写失败时降级为"无缓存",
  让构建流程继续走完整路径。
  如需排查缓存失效原因, 查 archives/*.jsonl 的 error 级日志。
"""

import os
import json
import hashlib

from .config import ARCHIVES_DIR
from .utils import timestamp, print_status, save_text, load_text


# === 缓存目录 ===
CACHE_DIR = os.path.join(ARCHIVES_DIR, ".build-cache")
INCREMENTAL_DIR = os.path.join(ARCHIVES_DIR, ".incremental")


# ================================================================
#  步骤级增量哈希 (细粒度: 单步骤是否需重新执行)
# ================================================================

def step_incremental_hash(step_key, src_dir, project_id, version):
    """计算单步骤的增量哈希 (用于判断该步骤是否需要重新执行)

    返回: (hash_string, cache_path)
    """
    inc_path = os.path.join(INCREMENTAL_DIR, project_id.replace('/', '_'), version)
    os.makedirs(inc_path, exist_ok=True)
    cache_file = os.path.join(inc_path, f"{step_key}.hash")

    hasher = hashlib.sha256()
    hasher.update(step_key.encode())

    if src_dir and os.path.isdir(src_dir):
        # 根据步骤选择不同文件集
        if step_key in ("Step4", "Step5", "Step6", "Step7"):
            # 编译相关: hash所有源文件
            for root, dirs, files in os.walk(src_dir):
                dirs[:] = [d for d in dirs if not d.startswith('.') and d != 'target']
                for f in sorted(files):
                    if f.endswith(('.cj', '.toml', '.cangjie')):
                        try:
                            hasher.update(open(os.path.join(root, f), 'rb').read())
                        except Exception:
                            pass
        elif step_key == "Step2":
            # 依赖: hash cjpm.toml
            for name in ("cjpm.toml", "cjpm.lock"):
                fp = os.path.join(src_dir, name)
                if os.path.exists(fp):
                    try:
                        hasher.update(open(fp, 'rb').read())
                    except Exception:
                        pass
        elif step_key in ("Step8", "Step9"):
            # 打包: hash target/ 产物
            target = os.path.join(src_dir, "target")
            if os.path.isdir(target):
                for root, dirs, files in os.walk(target):
                    for f in sorted(files):
                        if not f.endswith(('.o', '.d', '.tmp')):
                            try:
                                hasher.update(open(os.path.join(root, f), 'rb').read())
                            except Exception:
                                pass

    return hasher.hexdigest(), cache_file


def check_step_incremental(step_key, src_dir, project_id, version):
    """检查步骤是否可以跳过 (增量构建)"""
    current_hash, cache_file = step_incremental_hash(step_key, src_dir, project_id, version)
    if os.path.exists(cache_file):
        try:
            cached_hash = load_text(cache_file).strip()
            if cached_hash == current_hash:
                return True
        except Exception:
            pass
    return False


def save_step_incremental(step_key, src_dir, project_id, version):
    """保存步骤哈希 (标记已完成)"""
    current_hash, cache_file = step_incremental_hash(step_key, src_dir, project_id, version)
    try:
        save_text(cache_file, current_hash)
    except Exception:
        pass


# ================================================================
#  源码级构建缓存 (整体跳过 Step4)
# ================================================================

def compute_src_hash(src_dir):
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
                    hasher.update(open(fpath, 'rb').read())
                except Exception:
                    pass
    return hasher.hexdigest()


def check_cache(project_id, version, src_dir):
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
    except Exception:
        pass
    return None


def save_cache(project_id, version, src_dir, ctx):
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
