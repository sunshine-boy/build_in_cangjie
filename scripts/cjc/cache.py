"""
cjc/cache.py - 构建缓存与增量构建哈希管理
==========================================

从 driver.py 拆出，负责:
  - 步骤级增量哈希 (判断单步骤是否可跳过)
  - 源码级构建缓存 (Step4 整体跳过)
  - 远程构建缓存 (C1: 接入 cj-pkgs 共享缓存)

异常处理策略 (P2-1 + P3-2 审查结论):
  本模块多处 `except Exception: pass` 用于文件读取容错 ——
  hash 计算时某个文件读不了 (权限/被占用/已删除) 就跳过该文件,
  hash 仍可继续。这是有意为之的设计:
    1. hash 不准确 > 构建中断 (最坏情况是增量跳过失效, 重新构建)
    2. 文件级容错避免单个坏文件拖垮整个缓存层
  check/save 类函数的 pass 同理: 缓存读写失败时降级为"无缓存",
  让构建流程继续走完整路径。
  远程缓存部分 (C1: push_remote_cache/pull_remote_cache) 全部使用
  log_json("remote_cache_warn", ...) 记录, 网络失败时降级为本地缓存。
  如需排查缓存失效原因, 查 archives/*.jsonl 的 error/warn 级日志。
"""

import os
import json
import hashlib
import gzip
import io

from .config import ARCHIVES_DIR, REMOTE_CACHE_URL, REMOTE_CACHE_ENABLED, CACHE_COMPRESS_LEVEL
from .utils import timestamp, print_status, save_text, load_text, log_json, run_cmd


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


# ================================================================
#  C4 文件级+符号级增量构建 (细粒度: 仅重编受影响编译单元)
# ================================================================

def compute_file_hashes(src_dir):
    """计算每个 .cj 文件的哈希 (文件级增量)

    返回:
        dict: {"relative/path/file.cj": "sha256hash", ...}
    """
    if not src_dir or not os.path.isdir(src_dir):
        return {}

    hashes = {}
    for root, dirs, files in os.walk(src_dir):
        dirs[:] = [d for d in dirs if not d.startswith('.') and d != 'target']
        for f in sorted(files):
            if f.endswith(('.cj', '.cangjie')):
                fpath = os.path.join(root, f)
                rel = os.path.relpath(fpath, src_dir)
                try:
                    hasher = hashlib.sha256()
                    with open(fpath, 'rb') as fh:
                        hasher.update(fh.read())
                    hashes[rel] = hasher.hexdigest()
                except Exception:
                    pass
    return hashes


def check_file_incremental(src_dir, project_id, version):
    """检查哪些 .cj 文件发生了变更 (文件级增量)

    读取上次构建时保存的文件哈希快照, 与当前文件对比。

    返回:
        dict: {
            "changed": ["src/main.cj", "src/util.cj"],
            "unchanged": ["src/constants.cj"],
            "new": ["src/new_module.cj"],
            "total": 10,
            "changed_count": 2,
        }
    """
    inc_path = os.path.join(INCREMENTAL_DIR, project_id.replace('/', '_'), version)
    snapshot_file = os.path.join(inc_path, "file_hashes.json")
    current = compute_file_hashes(src_dir)

    if not os.path.exists(snapshot_file):
        # 首次构建: 所有文件都是新的
        return {
            "changed": [],
            "unchanged": [],
            "new": list(current.keys()),
            "total": len(current),
            "changed_count": 0,
            "new_count": len(current),
        }

    try:
        previous = json.loads(load_text(snapshot_file))
    except Exception:
        return {
            "changed": list(current.keys()),
            "unchanged": [],
            "new": [],
            "total": len(current),
            "changed_count": len(current),
            "new_count": 0,
        }

    changed = []
    unchanged = []
    new_files = []

    for fpath, fhash in current.items():
        if fpath in previous:
            if previous[fpath] == fhash:
                unchanged.append(fpath)
            else:
                changed.append(fpath)
        else:
            new_files.append(fpath)

    return {
        "changed": changed,
        "unchanged": unchanged,
        "new": new_files,
        "total": len(current),
        "changed_count": len(changed),
        "new_count": len(new_files),
    }


def save_file_hashes(src_dir, project_id, version):
    """保存文件哈希快照"""
    inc_path = os.path.join(INCREMENTAL_DIR, project_id.replace('/', '_'), version)
    os.makedirs(inc_path, exist_ok=True)
    snapshot_file = os.path.join(inc_path, "file_hashes.json")
    hashes = compute_file_hashes(src_dir)
    save_text(snapshot_file, json.dumps(hashes, indent=2))


def parse_compile_commands(src_dir):
    """解析 cjpm 生成的 compile_commands.json

    从 cjpm build 产出的 compile_commands.json 中,
    提取源文件 → 编译单元的映射关系。

    返回:
        list[dict]: [
            {
                "file": "src/main.cj",
                "output": "target/debug/main.o",
                "arguments": ["cjc", "build", ...],
            },
            ...
        ]
        空列表表示不存在或解析失败。
    """
    # 在多个可能的位置查找 compile_commands.json
    candidates = [
        os.path.join(src_dir, "compile_commands.json"),
        os.path.join(src_dir, "target", "compile_commands.json"),
        os.path.join(src_dir, "build", "compile_commands.json"),
    ]

    for cpath in candidates:
        if os.path.exists(cpath):
            try:
                cmds = json.loads(load_text(cpath))
                if isinstance(cmds, list):
                    return cmds
            except Exception:
                pass
    return []


def compute_affected_files(src_dir, project_id, version):
    """计算受影响的编译单元 (文件级 + 编译依赖)

    基于:
      1. compute_file_hashes 检测到的变更文件
      2. compile_commands.json 提供的编译单元映射
      3. 符号依赖图 (从 .cj 源码的 use/import 语句提取)

    返回:
        dict: {
            "direct": ["src/main.cj"],              # 直接变更的文件
            "affected": ["src/dep.cj"],              # 受影响的编译单元
            "all_to_rebuild": ["src/main.cj", "src/dep.cj"],
            "skipped": ["src/constants.cj"],         # 可跳过的文件
        }
    """
    inc = check_file_incremental(src_dir, project_id, version)
    direct_changed = set(inc.get("changed", []) + inc.get("new", []))

    if not direct_changed:
        return {
            "direct": [], "affected": [],
            "all_to_rebuild": [], "skipped": inc.get("unchanged", []),
        }

    # 解析 compile_commands 获取编译单元映射
    cmds = parse_compile_commands(src_dir)

    # 提取符号依赖 (use/import 语句)
    dep_graph = _build_dep_graph(src_dir)

    # 计算传递闭包: 变更文件 → 直接影响 → 间接影响
    affected = set()
    to_process = list(direct_changed)

    while to_process:
        f = to_process.pop()
        if f in affected:
            continue
        affected.add(f)
        # 找到依赖此文件的所有文件
        for dependent in dep_graph.get(f, []):
            if dependent not in affected:
                to_process.append(dependent)

    all_to_rebuild = sorted(direct_changed | affected)
    skipped = [f for f in inc.get("unchanged", []) if f not in all_to_rebuild]

    return {
        "direct": sorted(direct_changed),
        "affected": sorted(affected - direct_changed),
        "all_to_rebuild": all_to_rebuild,
        "skipped": skipped,
    }


def _build_dep_graph(src_dir):
    """从 .cj 源码构建符号依赖图

    扫描 src/ 下的 .cj 文件, 提取 use/import/from 语句,
    构建 {file: [dependent_files]} 的依赖映射。

    返回:
        dict: {
            "src/a.cj": ["src/b.cj"],   # b.cj 使用了 a.cj 中的符号
            "src/b.cj": ["src/c.cj"],
        }
    """
    if not src_dir or not os.path.isdir(src_dir):
        return {}

    # 第一步: 扫描所有 .cj 文件, 提取 use/import 语句
    file_imports = {}  # {file: [imported_symbols]}
    all_cj_files = []

    for root, dirs, files in os.walk(src_dir):
        dirs[:] = [d for d in dirs if not d.startswith('.') and d != 'target']
        for f in files:
            if f.endswith(('.cj', '.cangjie')):
                fpath = os.path.join(root, f)
                rel = os.path.relpath(fpath, src_dir)
                all_cj_files.append(rel)
                try:
                    content = open(fpath, 'r', encoding='utf-8').read()
                    imports = set()
                    for line in content.split('\n'):
                        stripped = line.strip()
                        # use pkg::module::Symbol
                        # import pkg.module
                        # from pkg import Symbol
                        if stripped.startswith(('use ', 'import ', 'from ')):
                            # 提取引用的包名/模块名
                            for kw in ('use ', 'import ', 'from '):
                                if stripped.startswith(kw):
                                    rest = stripped[len(kw):]
                                    # 取第一个标识符作为引用目标
                                    parts = rest.split()
                                    if parts:
                                        imports.add(parts[0].rstrip('::'))
                                    break
                    file_imports[rel] = imports
                except Exception:
                    file_imports[rel] = set()

    # 第二步: 建立依赖反向映射 (i → j: j 使用了 i 中的符号)
    dep_graph = {}
    for file_a in all_cj_files:
        # 从文件名推断可能的模块名
        module_a = file_a.replace('/', '::').replace('.cj', '')

        for file_b, imports_b in file_imports.items():
            if file_a == file_b:
                continue
            # 检查 b 是否引用了 a 的模块
            if module_a in imports_b or module_a.split('::')[-1] in imports_b:
                dep_graph.setdefault(file_a, set()).add(file_b)

    return {k: sorted(v) for k, v in dep_graph.items()}


def print_incremental_report(src_dir, project_id, version):
    """打印文件级增量构建报告"""
    affected = compute_affected_files(src_dir, project_id, version)
    inc = check_file_incremental(src_dir, project_id, version)

    print(f"  📊 文件级增量分析: {project_id} v{version}")
    print(f"  {'─' * 50}")
    print(f"  总文件:    {inc['total']}")
    print(f"  已变更:    {inc['changed_count']} ({', '.join(inc['changed'][:5])}{'...' if len(inc['changed']) > 5 else ''})")
    print(f"  新增:      {inc['new_count']}")
    print(f"  受影响:    {len(affected['affected'])} 个间接依赖")
    print(f"  需重编译:  {len(affected['all_to_rebuild'])} 个文件")
    print(f"  可跳过:    {len(affected['skipped'])} 个文件")

    if affected['all_to_rebuild']:
        print(f"\n  需重编译列表:")
        for f in affected['all_to_rebuild']:
            tag = " 🔄 变更" if f in inc.get("changed", []) else " 📦 新增" if f in inc.get("new",[]) else " 🔗 依赖"
            print(f"    {f}{tag}")


def cmd_incremental(args):
    """CLI: cjc-run.py incremental [check|save|report|graph] <project>

    用法:
      cjc-run.py incremental check <project> [version]   检查文件级变更
      cjc-run.py incremental save <project> [version]    保存文件哈希快照
      cjc-run.py incremental report <project> [version]  显示增量报告 (含编译依赖)
      cjc-run.py incremental graph <project> [version]   显示符号依赖图
    """
    if len(args) < 2:
        print("用法: cjc-run.py incremental check|save|report|graph <project> [version]")
        print("  文件级增量: 仅 recompile 变更文件及其受影响编译单元")
        return

    subcmd = args[0]
    project_id = args[1]
    version = args[2] if len(args) > 2 else "latest"

    # 获取 src_dir
    src_dir = None
    try:
        from .registry import _resolve_project_path
        pp = _resolve_project_path(project_id)
        if version == "latest":
            versions = [d for d in os.listdir(pp) if os.path.isdir(os.path.join(pp, d))]
            version = sorted(versions)[-1] if versions else "latest"
        vp = os.path.join(pp, version)
        mf = os.path.join(vp, "manifest.yaml")
        if os.path.exists(mf):
            m = load_yaml(mf)
            src_dir = m.get("build_config", {}).get("src_dir", "")
            if not src_dir or not os.path.isdir(src_dir):
                src_dir = os.path.join(vp, "src")
        else:
            src_dir = os.path.join(vp, "src")
    except Exception:
        print_status("无法解析项目路径", "ERROR")
        return

    if not src_dir or not os.path.isdir(src_dir):
        print_status(f"源码目录不存在: {src_dir}", "ERROR")
        return

    if subcmd == "check":
        inc = check_file_incremental(src_dir, project_id, version)
        print(f"\n  📋 文件级增量检查: {project_id} v{version}")
        print(f"  {'─' * 50}")
        print(f"  总文件:  {inc['total']}")
        print(f"  未变更:  {len(inc['unchanged'])}")
        print(f"  已变更:  {inc['changed_count']}")
        print(f"  新增:    {inc['new_count']}")
        if inc['changed']:
            print(f"\n  变更文件:")
            for f in inc['changed'][:10]:
                print(f"    🔄 {f}")
        if inc['new']:
            for f in inc['new'][:10]:
                print(f"    📦 {f}")

    elif subcmd == "save":
        save_file_hashes(src_dir, project_id, version)
        print_status(f"文件哈希快照已保存: {project_id} v{version}", "OK")

    elif subcmd == "report":
        print_incremental_report(src_dir, project_id, version)

    elif subcmd == "graph":
        # 显示符号依赖图
        dep_graph = _build_dep_graph(src_dir)
        if not dep_graph:
            print_status("无符号依赖关系", "INFO")
            return
        print(f"\n  🔗 符号依赖图: {project_id} v{version}")
        print(f"  {'─' * 50}")
        for src_file, deps in sorted(dep_graph.items()):
            if deps:
                print(f"  {src_file}")
                for dep in deps:
                    print(f"    ← {dep}")
        print(f"\n  总节点: {len(dep_graph)}")
    else:
        print(f"未知子命令: {subcmd}")


# ================================================================
#  C1 远程构建缓存 — 接入 cj-pkgs 共享缓存层
# ================================================================

def _remote_cache_key(project_id, version, src_hash):
    """生成远程缓存键: 用于唯一标识一次构建的缓存

    格式: {project_id}/{version}/{src_hash[:16]}.cache.gz
    其中 src_hash 是源码内容的哈希, 相同源码 → 相同缓存键 → 缓存命中
    """
    safe_project = project_id.replace("/", "-")
    return f"{safe_project}/{version}/{src_hash[:16]}.cache.gz"


def push_remote_cache(project_id, version, src_hash, build_artifacts_dir):
    """上传构建产物到远程缓存 (cj-pkgs / S3 / HTTP)

    参数:
        project_id: 项目 ID
        version: 版本号
        src_hash: 源码哈希 (compute_src_hash)
        build_artifacts_dir: 构建产物目录 (如 target/ 或 packaging/)

    返回:
        bool: 是否上传成功
    """
    if not REMOTE_CACHE_ENABLED:
        return False

    cache_key = _remote_cache_key(project_id, version, src_hash)

    if not os.path.isdir(build_artifacts_dir):
        print_status(f"远程缓存: 构建产物目录不存在: {build_artifacts_dir}", "WARN")
        return False

    # 打包构建产物到 gzip 内存缓冲区
    import tarfile
    buf = io.BytesIO()
    try:
        with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=CACHE_COMPRESS_LEVEL) as tar:
            tar.add(build_artifacts_dir, arcname=".")
        payload = buf.getvalue()
    except Exception as e:
        log_json("remote_cache_warn", {"action": "compress", "error": str(e)})
        return False

    # 上传到远程缓存
    # 支持两种协议:
    #   1. cj-pkgs://host/path  → 使用 cj-pkgs CLI 上传
    #   2. https://host/path     → HTTP PUT
    #   3. 文件路径              → 本地文件复制 (用于测试 / 共享卷)
    success = False
    url = REMOTE_CACHE_URL.rstrip("/")

    if url.startswith("cj-pkgs://"):
        # 使用 cj-pkgs CLI 上传
        remote_path = f"{url}/{cache_key}"
        result = run_cmd(
            f"cj-pkgs push {remote_path}",
            timeout=120,
        )
        if result["success"]:
            # 通过 stdin 管道传输 payload
            import subprocess
            try:
                proc = subprocess.Popen(
                    ["cj-pkgs", "push", remote_path],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                stdout, stderr = proc.communicate(input=payload, timeout=120)
                success = proc.returncode == 0
            except Exception as e:
                log_json("remote_cache_warn", {"action": "cj-pkgs_push", "error": str(e)})
        else:
            log_json("remote_cache_warn", {"action": "cj-pkgs_cli", "error": "cj-pkgs not found"})

    elif url.startswith(("http://", "https://")):
        # HTTP PUT 上传
        try:
            import urllib.request
            req = urllib.request.Request(
                f"{url}/{cache_key}",
                data=payload,
                method="PUT",
                headers={"Content-Type": "application/gzip"},
            )
            with urllib.request.urlopen(req, timeout=60) as resp:
                success = resp.status == 200
        except Exception as e:
            log_json("remote_cache_warn", {"action": "http_put", "error": str(e)})

    else:
        # 本地文件: 用于测试 / 共享卷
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

    参数:
        project_id: 项目 ID
        version: 版本号
        src_hash: 源码哈希
        output_dir: 下载产物解压到的目录

    返回:
        bool: 是否下载成功 (缓存命中)
    """
    if not REMOTE_CACHE_ENABLED:
        return False

    cache_key = _remote_cache_key(project_id, version, src_hash)
    url = REMOTE_CACHE_URL.rstrip("/")

    payload = None

    if url.startswith("cj-pkgs://"):
        # 使用 cj-pkgs CLI 下载
        remote_path = f"{url}/{cache_key}"
        try:
            import subprocess
            proc = subprocess.Popen(
                ["cj-pkgs", "pull", remote_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            stdout, stderr = proc.communicate(timeout=60)
            if proc.returncode == 0:
                payload = stdout
        except Exception as e:
            log_json("remote_cache_warn", {"action": "cj-pkgs_pull", "error": str(e)})

    elif url.startswith(("http://", "https://")):
        # HTTP GET 下载
        try:
            import urllib.request
            with urllib.request.urlopen(f"{url}/{cache_key}", timeout=60) as resp:
                if resp.status == 200:
                    payload = resp.read()
        except Exception as e:
            log_json("remote_cache_warn", {"action": "http_get", "error": str(e)})

    else:
        # 本地文件
        local_path = os.path.join(url, cache_key)
        if os.path.exists(local_path):
            try:
                with open(local_path, "rb") as f:
                    payload = f.read()
            except Exception as e:
                log_json("remote_cache_warn", {"action": "local_read", "error": str(e)})

    if payload is None:
        return False

    # 解压到目标目录
    import tarfile
    try:
        os.makedirs(output_dir, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tar:
            tar.extractall(output_dir)
        size_kb = len(payload) / 1024
        print_status(f"远程缓存命中: {cache_key} ({size_kb:.0f} KB) → {output_dir}", "OK")
        log_json("remote_cache", {"action": "pull_hit", "key": cache_key, "size_kb": round(size_kb)})
        return True
    except Exception as e:
        log_json("remote_cache_warn", {"action": "decompress", "error": str(e)})
        return False


def check_remote_cache(project_id, version, src_hash):
    """检查远程缓存是否存在 (不下载)

    返回: bool
    """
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
        local_path = os.path.join(url, cache_key)
        return os.path.exists(local_path)


def cmd_cache(args):
    """CLI: cjc-run.py cache [status|push|pull|check]

    用法:
      cjc-run.py cache status                   查看缓存配置和统计
      cjc-run.py cache push <project> <version>  上传本地缓存到远程
      cjc-run.py cache pull <project> <version>  从远程下载缓存到本地
      cjc-run.py cache check <project> <version> 检查远程缓存是否存在
    """
    subcmd = args[0] if args else "status"

    if subcmd == "status":
        _cmd_cache_status()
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


def _cmd_cache_status():
    """显示缓存配置和统计"""
    print_status("本地缓存 开启", "OK")
    print(f"  目录: {CACHE_DIR}")
    # 统计本地缓存
    local_count = 0
    if os.path.isdir(CACHE_DIR):
        for root, dirs, files in os.walk(CACHE_DIR):
            local_count += sum(1 for f in files if f == "cache.json")
    print(f"  条目: {local_count} 个")

    if REMOTE_CACHE_ENABLED:
        print_status(f"远程缓存 开启 → {REMOTE_CACHE_URL}", "OK")
    else:
        print_status("远程缓存 关闭 (设置 CJC_REMOTE_CACHE_URL 环境变量启用)", "INFO")


def _cmd_cache_push(project_id, version):
    """手动推送本地缓存到远程"""
    # 查找本地缓存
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

    # 查找构建产物
    from .registry import _resolve_project_path
    proj_path = _resolve_project_path(project_id)
    ver_path = os.path.join(proj_path, version)
    packaging_dir = os.path.join(ver_path, "packaging")
    target_dir = os.path.join(ver_path, "src", "target") if os.path.isdir(os.path.join(ver_path, "src", "target")) else None

    artifacts_dir = packaging_dir if os.path.isdir(packaging_dir) else target_dir if target_dir else None
    if not artifacts_dir:
        print_status("未找到构建产物目录 (packaging/ 或 src/target/)", "WARN")
        return

    print_status(f"推送远程缓存: {project_id} v{version}", "STEP")
    success = push_remote_cache(project_id, version, src_hash, artifacts_dir)
    if success:
        print_status("推送完成", "OK")
    else:
        print_status("推送失败", "ERROR")


def _cmd_cache_pull(project_id, version):
    """从远程下载缓存到本地"""
    # 计算 src_hash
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
    success = pull_remote_cache(project_id, version, src_hash, output_dir)
    if success:
        print_status("下载完成", "OK")
    else:
        print_status("远程缓存未命中", "INFO")


def _cmd_cache_check(project_id, version):
    """检查远程缓存是否存在"""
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

    exists = check_remote_cache(project_id, version, src_hash)
    if exists:
        print_status(f"远程缓存存在: {project_id} v{version}", "OK")
    else:
        print_status(f"远程缓存不存在: {project_id} v{version}", "INFO")
