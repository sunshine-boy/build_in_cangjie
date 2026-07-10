"""
cjc/incremental_cache.py — C4 文件级+符号级增量构建
=====================================================
从 cache.py 拆分 (P3-4), 负责文件级增量构建的细化:
  - 每个 .cj 文件独立跟踪哈希
  - 符号依赖图 (use/import 提取)
  - compile_commands.json 解析
  - 仅重编受影响编译单元

依赖: config (ARCHIVES_DIR) + utils + cache (CACHE_DIR/INCREMENTAL_DIR)
"""

import os
import json
import hashlib

from .config import ARCHIVES_DIR, INCREMENTAL_DIR
from .utils import print_status, timestamp, log_json
from .io_helpers import save_text, load_text, load_yaml


def compute_file_hashes(src_dir: str) -> None:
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
                except (OSError, ValueError) as e:
                    log_json("cache_warn", {"action": "file_hash_read", "file": rel, "error": str(e)})
    return hashes


def check_file_incremental(src_dir: str, project_id: str, version: str) -> None:
    """检查哪些 .cj 文件发生了变更 (文件级增量)

    返回:
        dict: {"changed": [...], "unchanged": [...], "new": [...], "total": N, ...}
    """
    inc_path = os.path.join(INCREMENTAL_DIR, project_id.replace('/', '_'), version)
    snapshot_file = os.path.join(inc_path, "file_hashes.json")
    current = compute_file_hashes(src_dir)

    if not os.path.exists(snapshot_file):
        return {"changed": [], "unchanged": [], "new": list(current.keys()),
                "total": len(current), "changed_count": 0, "new_count": len(current)}

    try:
        previous = json.loads(load_text(snapshot_file))
    except (OSError, ValueError) as e:
        log_json("cache_warn", {"action": "file_incremental_load", "project": project_id, "error": str(e)})
        return {"changed": list(current.keys()), "unchanged": [], "new": [],
                "total": len(current), "changed_count": len(current), "new_count": 0}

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

    return {"changed": changed, "unchanged": unchanged, "new": new_files,
            "total": len(current), "changed_count": len(changed), "new_count": len(new_files)}


def save_file_hashes(src_dir: str, project_id: str, version: str) -> None:
    """保存文件哈希快照"""
    inc_path = os.path.join(INCREMENTAL_DIR, project_id.replace('/', '_'), version)
    os.makedirs(inc_path, exist_ok=True)
    snapshot_file = os.path.join(inc_path, "file_hashes.json")
    hashes = compute_file_hashes(src_dir)
    save_text(snapshot_file, json.dumps(hashes, indent=2))


def parse_compile_commands(src_dir: str) -> None:
    """解析 cjpm 生成的 compile_commands.json

    返回:
        list[dict]: [{"file": "...", "output": "...", "arguments": [...]}, ...]
    """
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
            except (OSError, ValueError) as e:
                log_json("cache_warn", {"action": "compile_commands_parse", "file": cpath, "error": str(e)})
    return []


def compute_affected_files(src_dir: str, project_id: str, version: str) -> None:
    """计算受影响的编译单元 (文件级 + 编译依赖)"""
    inc = check_file_incremental(src_dir, project_id, version)
    direct_changed = set(inc.get("changed", []) + inc.get("new", []))

    if not direct_changed:
        return {"direct": [], "affected": [], "all_to_rebuild": [],
                "skipped": inc.get("unchanged", [])}

    dep_graph = _build_dep_graph(src_dir)
    affected = set()
    to_process = list(direct_changed)
    while to_process:
        f = to_process.pop()
        if f in affected:
            continue
        affected.add(f)
        for dependent in dep_graph.get(f, []):
            if dependent not in affected:
                to_process.append(dependent)

    all_to_rebuild = sorted(direct_changed | affected)
    skipped = [f for f in inc.get("unchanged", []) if f not in all_to_rebuild]

    return {"direct": sorted(direct_changed),
            "affected": sorted(affected - direct_changed),
            "all_to_rebuild": all_to_rebuild, "skipped": skipped}


def _build_dep_graph(src_dir: str) -> None:
    """从 .cj 源码构建符号依赖图 (use/import/from 语句)"""
    if not src_dir or not os.path.isdir(src_dir):
        return {}

    file_imports = {}
    all_cj_files = []

    for root, dirs, files in os.walk(src_dir):
        dirs[:] = [d for d in dirs if not d.startswith('.') and d != 'target']
        for f in files:
            if f.endswith(('.cj', '.cangjie')):
                fpath = os.path.join(root, f)
                rel = os.path.relpath(fpath, src_dir)
                all_cj_files.append(rel)
                try:
                    with open(fpath, 'r', encoding='utf-8') as fh:
                        content = fh.read()
                    imports = set()
                    for line in content.split('\n'):
                        stripped = line.strip()
                        if stripped.startswith(('use ', 'import ', 'from ')):
                            for kw in ('use ', 'import ', 'from '):
                                if stripped.startswith(kw):
                                    parts = stripped[len(kw):].split()
                                    if parts:
                                        imports.add(parts[0].rstrip('::'))
                                    break
                    file_imports[rel] = imports
                except (OSError, ValueError) as e:
                    log_json("cache_warn", {"action": "dep_graph_parse", "file": rel, "error": str(e)})
                    file_imports[rel] = set()

    dep_graph = {}
    for file_a in all_cj_files:
        module_a = file_a.replace('/', '::').replace('.cj', '')
        for file_b, imports_b in file_imports.items():
            if file_a == file_b:
                continue
            if module_a in imports_b or module_a.split('::')[-1] in imports_b:
                dep_graph.setdefault(file_a, set()).add(file_b)

    return {k: sorted(v) for k, v in dep_graph.items()}


def print_incremental_report(src_dir: str, project_id: str, version: str) -> None:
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


def cmd_incremental(args: list) -> None:
    """CLI: cjc-run.py incremental [check|save|report|graph] <project>"""
    if len(args) < 2:
        print("用法: cjc-run.py incremental check|save|report|graph <project> [version]")
        print("  文件级增量: 仅 recompile 变更文件及其受影响编译单元")
        return
    subcmd = args[0]
    project_id = args[1]
    version = args[2] if len(args) > 2 else "latest"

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
        print(f"\n  📋 文件级增量检查: {project_id} v{version}\n  {'─' * 50}")
        print(f"  总文件: {inc['total']}  |  未变更: {len(inc['unchanged'])}  |  已变更: {inc['changed_count']}  |  新增: {inc['new_count']}")
        if inc['changed']:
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
        dep_graph = _build_dep_graph(src_dir)
        if not dep_graph:
            print_status("无符号依赖关系", "INFO")
            return
        print(f"\n  🔗 符号依赖图: {project_id} v{version}\n  {'─' * 50}")
        for src_file, deps in sorted(dep_graph.items()):
            if deps:
                print(f"  {src_file}")
                for dep in deps:
                    print(f"    ← {dep}")
        print(f"\n  总节点: {len(dep_graph)}")
    else:
        print(f"未知子命令: {subcmd}")
