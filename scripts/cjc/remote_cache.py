"""
cjc/remote_cache.py — C1 远程构建缓存
==========================================
从 cache.py 拆分 (P3-4), 负责远程构建缓存:
  - push_remote_cache: 上传构建产物到远程 (cj-pkgs/HTTP/本地)
  - pull_remote_cache: 从远程下载构建产物
  - check_remote_cache: 检查远程缓存是否存在
  - CLI: cjc-run.py cache [status|push|pull|check]

依赖: config + utils + cache (compute_src_hash)
"""

import os
import json
import hashlib
import gzip
import io

from .config import ARCHIVES_DIR, CACHE_DIR, REMOTE_CACHE_URL, REMOTE_CACHE_ENABLED, CACHE_COMPRESS_LEVEL
from .utils import print_status, timestamp, save_text, load_text, log_json, run_cmd, _safe_extractall


def _remote_cache_key(project_id, version, src_hash):
    """生成远程缓存键"""
    safe_project = project_id.replace("/", "-")
    return f"{safe_project}/{version}/{src_hash[:16]}.cache.gz"


def push_remote_cache(project_id, version, src_hash, build_artifacts_dir):
    """上传构建产物到远程缓存

    返回: bool 是否上传成功
    """
    if not REMOTE_CACHE_ENABLED:
        return False

    cache_key = _remote_cache_key(project_id, version, src_hash)
    if not os.path.isdir(build_artifacts_dir):
        print_status(f"远程缓存: 构建产物目录不存在: {build_artifacts_dir}", "WARN")
        return False

    import tarfile
    buf = io.BytesIO()
    try:
        with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=CACHE_COMPRESS_LEVEL) as tar:
            tar.add(build_artifacts_dir, arcname=".")
        payload = buf.getvalue()
    except Exception as e:
        log_json("remote_cache_warn", {"action": "compress", "error": str(e)})
        return False

    success = False
    url = REMOTE_CACHE_URL.rstrip("/")

    if url.startswith("cj-pkgs://"):
        import subprocess as sp
        try:
            proc = sp.Popen(["cj-pkgs", "push", f"{url}/{cache_key}"],
                           stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE)
            stdout, stderr = proc.communicate(input=payload, timeout=120)
            success = proc.returncode == 0
        except Exception as e:
            log_json("remote_cache_warn", {"action": "cj-pkgs_push", "error": str(e)})
    elif url.startswith(("http://", "https://")):
        try:
            import urllib.request
            req = urllib.request.Request(
                f"{url}/{cache_key}", data=payload, method="PUT",
                headers={"Content-Type": "application/gzip"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                success = resp.status == 200
        except Exception as e:
            log_json("remote_cache_warn", {"action": "http_put", "error": str(e)})
    else:
        local_path = os.path.join(url, cache_key)
        try:
            os.makedirs(os.path.dirname(local_path), exist_ok=True)
            with open(local_path, "wb") as f:
                f.write(payload)
            success = True
        except Exception as e:
            log_json("remote_cache_warn", {"action": "local_write", "error": str(e)})

    if success:
        size_kb = len(payload) / 1024
        print_status(f"远程缓存已上传: {cache_key} ({size_kb:.0f} KB)", "OK")
        log_json("remote_cache", {"action": "push", "key": cache_key, "size_kb": round(size_kb)})
    else:
        print_status(f"远程缓存上传失败: {cache_key}", "WARN")
    return success


def pull_remote_cache(project_id, version, src_hash, output_dir):
    """从远程缓存下载构建产物

    返回: bool 是否下载成功
    """
    if not REMOTE_CACHE_ENABLED:
        return False

    cache_key = _remote_cache_key(project_id, version, src_hash)
    url = REMOTE_CACHE_URL.rstrip("/")
    payload = None

    if url.startswith("cj-pkgs://"):
        import subprocess as sp
        try:
            proc = sp.Popen(["cj-pkgs", "pull", f"{url}/{cache_key}"],
                           stdout=sp.PIPE, stderr=sp.PIPE)
            stdout, stderr = proc.communicate(timeout=60)
            if proc.returncode == 0:
                payload = stdout
        except Exception as e:
            log_json("remote_cache_warn", {"action": "cj-pkgs_pull", "error": str(e)})
    elif url.startswith(("http://", "https://")):
        try:
            import urllib.request
            with urllib.request.urlopen(f"{url}/{cache_key}", timeout=60) as resp:
                if resp.status == 200:
                    payload = resp.read()
        except Exception as e:
            log_json("remote_cache_warn", {"action": "http_get", "error": str(e)})
    else:
        local_path = os.path.join(url, cache_key)
        if os.path.exists(local_path):
            try:
                with open(local_path, "rb") as f:
                    payload = f.read()
            except Exception as e:
                log_json("remote_cache_warn", {"action": "local_read", "error": str(e)})

    if payload is None:
        return False

    import tarfile
    try:
        os.makedirs(output_dir, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tar:
            _safe_extractall(tar, output_dir)
        size_kb = len(payload) / 1024
        print_status(f"远程缓存命中: {cache_key} ({size_kb:.0f} KB) → {output_dir}", "OK")
        log_json("remote_cache", {"action": "pull_hit", "key": cache_key, "size_kb": round(size_kb)})
        return True
    except Exception as e:
        log_json("remote_cache_warn", {"action": "decompress", "error": str(e)})
        return False


def check_remote_cache(project_id, version, src_hash):
    """检查远程缓存是否存在 (不下载)"""
    if not REMOTE_CACHE_ENABLED:
        return False
    cache_key = _remote_cache_key(project_id, version, src_hash)
    url = REMOTE_CACHE_URL.rstrip("/")

    if url.startswith(("http://", "https://")):
        try:
            import urllib.request
            req = urllib.request.Request(f"{url}/{cache_key}", method="HEAD")
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status == 200
        except Exception:
            return False
    elif url.startswith("cj-pkgs://"):
        try:
            result = run_cmd(f"cj-pkgs exists {url}/{cache_key}", timeout=30)
            return result["success"]
        except Exception:
            return False
    else:
        return os.path.exists(os.path.join(url, cache_key))


def cmd_cache(args):
    """CLI: cjc-run.py cache [status|push|pull|check]"""
    subcmd = args[0] if args else "status"

    if subcmd == "status":
        print_status("本地缓存 开启", "OK")
        print(f"  目录: {CACHE_DIR}")
        local_count = 0
        if os.path.isdir(CACHE_DIR):
            for root, dirs, files in os.walk(CACHE_DIR):
                local_count += sum(1 for f in files if f == "cache.json")
        print(f"  条目: {local_count} 个")
        if REMOTE_CACHE_ENABLED:
            print_status(f"远程缓存 开启 → {REMOTE_CACHE_URL}", "OK")
        else:
            print_status("远程缓存 关闭 (设置 CJC_REMOTE_CACHE_URL 环境变量启用)", "INFO")
    elif subcmd == "push":
        if len(args) < 3:
            print("用法: cjc-run.py cache push <project> <version>")
            return
        _cmd_cache_push(args[1], args[2])
    elif subcmd == "pull":
        if len(args) < 3:
            print("用法: cjc-run.py cache pull <project> <version>")
            return
        _cmd_cache_pull(args[1], args[2])
    elif subcmd == "check":
        if len(args) < 3:
            print("用法: cjc-run.py cache check <project> <version>")
            return
        _cmd_cache_check(args[1], args[2])
    else:
        print(f"未知子命令: {subcmd}")
        print("  用法: cjc-run.py cache [status|push|pull|check]")


def _cmd_cache_push(project_id, version):
    """手动推送本地缓存到远程"""
    cache_path = os.path.join(CACHE_DIR, project_id.replace("/", "_"), version, "cache.json")
    if not os.path.exists(cache_path):
        print_status(f"本地缓存不存在: {project_id} v{version}", "WARN")
        print(f"  请先构建: cjc-run.py build {project_id} {version}")
        return
    try:
        cache = json.loads(load_text(cache_path))
    except Exception as e:
        print_status(f"缓存文件损坏: {e}", "ERROR")
        return
    src_hash = cache.get("src_hash", "")
    if not src_hash:
        print_status("缓存缺少 src_hash", "ERROR")
        return
    from .registry import _resolve_project_path
    proj_path = _resolve_project_path(project_id)
    ver_path = os.path.join(proj_path, version)
    packaging_dir = os.path.join(ver_path, "packaging")
    artifacts_dir = packaging_dir if os.path.isdir(packaging_dir) else None
    if not artifacts_dir:
        print_status("未找到构建产物目录 (packaging/)", "WARN")
        return
    print_status(f"推送远程缓存: {project_id} v{version}", "STEP")
    if push_remote_cache(project_id, version, src_hash, artifacts_dir):
        print_status("推送完成", "OK")
    else:
        print_status("推送失败", "ERROR")


def _cmd_cache_pull(project_id, version):
    """从远程下载缓存到本地"""
    from .cache import compute_src_hash
    from .registry import _resolve_project_path
    proj_path = _resolve_project_path(project_id)
    ver_path = os.path.join(proj_path, version)
    src_dir = os.path.join(ver_path, "src") if os.path.isdir(os.path.join(ver_path, "src")) else None
    if not src_dir:
        print_status(f"未找到源码目录: {project_id} v{version}", "WARN")
        return
    src_hash = compute_src_hash(src_dir)
    if not src_hash:
        print_status("无法计算 src_hash", "ERROR")
        return
    print_status(f"尝试远程缓存: {project_id} v{version} ({src_hash[:16]}...)", "STEP")
    output_dir = os.path.join(ver_path, "packaging")
    if pull_remote_cache(project_id, version, src_hash, output_dir):
        print_status("下载完成", "OK")
    else:
        print_status("远程缓存未命中", "INFO")


def _cmd_cache_check(project_id, version):
    """检查远程缓存是否存在"""
    from .cache import compute_src_hash
    from .registry import _resolve_project_path
    proj_path = _resolve_project_path(project_id)
    ver_path = os.path.join(proj_path, version)
    src_dir = os.path.join(ver_path, "src") if os.path.isdir(os.path.join(ver_path, "src")) else None
    if not src_dir:
        print_status(f"未找到源码目录: {project_id} v{version}", "WARN")
        return
    src_hash = compute_src_hash(src_dir)
    if not src_hash:
        print_status("无法计算 src_hash", "ERROR")
        return
    if check_remote_cache(project_id, version, src_hash):
        print_status(f"远程缓存存在: {project_id} v{version}", "OK")
    else:
        print_status(f"远程缓存不存在: {project_id} v{version}", "INFO")
