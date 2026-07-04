"""
cjc/trace.py — E4 构建溯源
==========================
反查某个产物由哪个项目/版本/补丁/commit 构建。

用法:
  cjc-run.py trace <artifact>         按文件名或路径追溯
  cjc-run.py trace <artifact> --sha256 按SHA256追溯
  cjc-run.py trace list               列出所有已归档产物
"""

import os
import sys
import json
import hashlib
import yaml

from .config import ARCHIVES_DIR
from .utils import print_status, format_step, timestamp, load_yaml, load_text, log_json


def _scan_archives():
    """扫描 archives/ 下所有项目的 packaging 目录, 收集产物信息
    
    返回:
        list[dict]: 每个产物的溯源信息
    """
    artifacts = []
    if not os.path.isdir(ARCHIVES_DIR):
        return artifacts

    for ns in sorted(os.listdir(ARCHIVES_DIR)):
        ns_path = os.path.join(ARCHIVES_DIR, ns)
        if not os.path.isdir(ns_path) or ns.startswith(".") or ns == "standard":
            continue
        for proj in sorted(os.listdir(ns_path)):
            proj_path = os.path.join(ns_path, proj)
            if not os.path.isdir(proj_path):
                continue
            project_id = f"{ns}/{proj}"

            for ver in sorted(os.listdir(proj_path)):
                ver_path = os.path.join(proj_path, ver)
                if not os.path.isdir(ver_path):
                    continue

                # 读取 manifest
                manifest_path = os.path.join(ver_path, "manifest.yaml")
                manifest = {}
                if os.path.exists(manifest_path):
                    try:
                        manifest = load_yaml(manifest_path)
                    except (OSError, yaml.YAMLError) as e:
                        log_json("trace_warn", {"action": "load_manifest", "file": manifest_path, "error": str(e)})

                # 读取 patches 信息
                patches_dir = os.path.join(ver_path, "patches")
                patches = []
                if os.path.isdir(patches_dir):
                    for fn in sorted(os.listdir(patches_dir)):
                        if fn.endswith(".patch"):
                            patches.append({
                                "file": fn,
                                "path": os.path.join(patches_dir, fn),
                            })

                # 扫描 packaging 产物
                pkg_dir = os.path.join(ver_path, "packaging")
                if not os.path.isdir(pkg_dir):
                    continue

                for fn in sorted(os.listdir(pkg_dir)):
                    fpath = os.path.join(pkg_dir, fn)
                    if not os.path.isfile(fpath) or fn.endswith(".sha256") or fn.endswith(".sbom.json"):
                        continue

                    sha256 = ""
                    sha_file = fpath + ".sha256"
                    if os.path.exists(sha_file):
                        try:
                            sha256 = load_text(sha_file).split()[0]
                        except (OSError, ValueError) as e:
                            log_json("trace_warn", {"action": "load_sha256", "file": sha_file, "error": str(e)})

                    pkg_info = manifest.get("build_config", {}).get("package", {})
                    artifacts.append({
                        "artifact": fn,
                        "path": fpath,
                        "size": os.path.getsize(fpath),
                        "sha256": sha256,
                        "project": project_id,
                        "version": ver,
                        "platform": pkg_info.get("platform", "?"),
                        "arch": pkg_info.get("arch", "?"),
                        "build_status": manifest.get("build_status", "?"),
                        "built_at": manifest.get("finished_at", manifest.get("created_at", "?")),
                        "patches": patches,
                        "cangjie_version": manifest.get("cangjie_version", "?"),
                        "license": manifest.get("license", "?"),
                        "manifest_path": manifest_path,
                    })
    return artifacts


def _compute_sha256(filepath):
    """计算文件 SHA256"""
    sha = hashlib.sha256()
    with open(filepath, 'rb') as f:
        while chunk := f.read(8192):
            sha.update(chunk)
    return sha.hexdigest()


def trace_artifact(query, use_sha256=False):
    """追溯产物的来源信息
    
    参数:
        query: 文件名或路径关键字 / SHA256
        use_sha256: 是否按 SHA256 匹配
    
    返回:
        list[dict]: 匹配的溯源信息列表
    """
    artifacts = _scan_archives()
    if not artifacts:
        return []

    q = query.lower()
    matches = []

    for a in artifacts:
        if use_sha256:
            if a["sha256"] and a["sha256"].startswith(q):
                matches.append(a)
        else:
            if q in a["artifact"].lower() or q in a["path"].lower():
                matches.append(a)

    return matches


def _show_trace(matches, max_results=10):
    """显示溯源结果"""
    if not matches:
        print_status("未找到匹配的产物", "INFO")
        print("  提示:")
        print("    cjc-run.py trace list                   查看所有产物")
        print("    cjc-run.py trace <filename>             按文件名搜索")
        print("    cjc-run.py trace <sha256> --sha256      按SHA256搜索")
        return

    print(f"\n  找到 {len(matches)} 个匹配结果:\n")
    for i, m in enumerate(matches[:max_results], 1):
        print(f"  [{i}] {'═' * 50}")
        print(f"      产物:     {m['artifact']}")
        print(f"      路径:     {m['path']}")
        print(f"      大小:     {m['size']:,} bytes")
        print(f"      SHA256:   {m['sha256'][:24]}...")
        print(f"      ────────────────────────────")
        print(f"      项目:     {m['project']}")
        print(f"      版本:     {m['version']}")
        print(f"      平台:     {m['platform']}-{m['arch']}")
        print(f"      构建状态: {m['build_status']}")
        print(f"      构建时间: {m['built_at']}")
        print(f"      仓颉版本: {m['cangjie_version']}")
        print(f"      许可证:   {m['license']}")
        print(f"      manifest: {m['manifest_path']}")

        if m["patches"]:
            print(f"      补丁:     {len(m['patches'])} 个")
            for p in m["patches"][:3]:
                print(f"                · {p['file']}")
            if len(m["patches"]) > 3:
                print(f"                · ... (+{len(m['patches']) - 3})")

    if len(matches) > max_results:
        print(f"\n  ... 还有 {len(matches) - max_results} 个匹配结果")


def _cmd_trace_list():
    """列出所有已归档产物"""
    artifacts = _scan_archives()
    if not artifacts:
        print_status("无已归档产物", "INFO")
        return

    print(format_step(f"已归档产物 ({len(artifacts)} 个)"))
    print(f"\n  {'产物名':<50} {'项目':<24} {'版本':<8} {'平台':<12} {'大小':<8}")
    print(f"  {'─'*50} {'─'*24} {'─'*8} {'─'*12} {'─'*8}")
    for a in sorted(artifacts, key=lambda x: x["path"]):
        size_str = f"{a['size']/1024:.0f}KB" if a['size'] < 1024*1024 else f"{a['size']/(1024*1024):.1f}MB"
        print(f"  {a['artifact'][:48]:<50} {a['project']:<24} {a['version']:<8} {a['platform']:<12} {size_str:<8}")


def cmd_trace(args):
    """CLI: cjc-run.py trace <artifact> [--sha256|list]

    用法:
      cjc-run.py trace <artifact>           按文件名追溯
      cjc-run.py trace <artifact> --sha256  按SHA256追溯
      cjc-run.py trace list                 列出所有产物
    """
    if not args:
        print("用法: cjc-run.py trace <artifact> [--sha256]")
        print("      cjc-run.py trace list")
        sys.exit(1)

    if args[0] == "list":
        _cmd_trace_list()
        return

    use_sha256 = "--sha256" in args
    query_list = [a for a in args if a != "--sha256"]
    query = " ".join(query_list)

    if not query:
        print("用法: cjc-run.py trace <artifact> [--sha256]")
        return

    print(format_step(f"🔍 构建溯源: {query}"))
    matches = trace_artifact(query, use_sha256=use_sha256)
    _show_trace(matches)
