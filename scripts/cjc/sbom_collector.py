"""cjc/sbom_collector.py — SBOM 聚合上传 (P3-18)

集中收集所有项目的 .sbom.json 文件，生成聚合 SBOM 清单。

用法:
  cjc-run.py sbom collect        收集所有项目的 SBOM
  cjc-run.py sbom summary        生成聚合摘要
  cjc-run.py sbom list           列出所有 SBOM 文件
"""

import os
import sys
import json

from .config import ARCHIVES_DIR
from .utils import print_status, format_step
from .io_helpers import save_text, load_text


def _find_all_sbom_files() -> list:
    """递归查找 archives/ 下所有 .sbom.json 文件"""
    result = []
    if not os.path.isdir(ARCHIVES_DIR):
        return result
    for root, dirs, files in os.walk(ARCHIVES_DIR):
        for f in files:
            if f.endswith(".sbom.json"):
                rel = os.path.relpath(os.path.join(root, f), ARCHIVES_DIR)
                try:
                    content = json.loads(load_text(os.path.join(root, f)))
                except (OSError, ValueError):
                    content = {}
                result.append({
                    "path": os.path.join(root, f),
                    "rel_path": rel,
                    "package_name": content.get("metadata", {}).get("component", {}).get("name", ""),
                    "version": content.get("metadata", {}).get("component", {}).get("version", ""),
                    "components": len(content.get("components", [])),
                })
    return result


def _collect_sboms(output_path: str = None) -> dict:
    """收集所有 SBOM 并生成聚合清单"""
    sboms = _find_all_sbom_files()
    if not sboms:
        print_status("未找到 .sbom.json 文件", "INFO")
        return {"status": "empty", "count": 0}

    aggregate = {
        "collected_at": __import__("time").strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_sboms": len(sboms),
        "total_components": sum(s["components"] for s in sboms),
        "sboms": sboms,
    }

    if output_path:
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        save_text(output_path, json.dumps(aggregate, indent=2, ensure_ascii=False))
        print_status(f"聚合 SBOM 已保存: {output_path}", "OK")

    return aggregate


def cmd_sbom(args: list) -> None:
    """CLI: cjc-run.py sbom [collect|summary|list] [...]"""
    if not args:
        print("用法:")
        print("  cjc-run.py sbom collect [--output=path]  收集所有 SBOM")
        print("  cjc-run.py sbom summary                  生成聚合摘要")
        print("  cjc-run.py sbom list                     列出所有 SBOM 文件")
        return

    subcmd = args[0]

    if subcmd == "collect":
        output_path = None
        for a in args[1:]:
            if a.startswith("--output="):
                output_path = a.split("=", 1)[1]
        result = _collect_sboms(output_path=output_path)
        print_status(f"收集完成: {result['total_sboms']} 个 SBOM, "
                     f"{result['total_components']} 个组件", "OK")

    elif subcmd == "summary":
        sboms = _find_all_sbom_files()
        if not sboms:
            print_status("未找到 .sbom.json 文件", "INFO")
            return
        total_components = sum(s["components"] for s in sboms)
        print(format_step(f"SBOM 聚合摘要 ({len(sboms)} 个)"))
        print(f"  总组件数: {total_components}")
        for s in sboms:
            print(f"  {s['rel_path']}")
            print(f"    包: {s['package_name'] or 'unknown'} v{s['version'] or '?'}, "
                  f"组件: {s['components']} 个")

    elif subcmd == "list":
        sboms = _find_all_sbom_files()
        if not sboms:
            print_status("未找到 .sbom.json 文件", "INFO")
            return
        print(format_step(f"SBOM 文件列表 ({len(sboms)} 个)"))
        for s in sboms:
            print(f"  {s['rel_path']}")
    else:
        print(f"未知子命令: {subcmd}")
        print("可用: collect, summary, list")
        sys.exit(1)
