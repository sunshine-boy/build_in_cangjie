"""cjc/port_analysis.py — D2 TPC 移植: 远程仓库结构分析 (拆分阶段2: 自 port.py 拆出)

机械拆分自 port.py L65-211 (analyze_repo/_infer_package/_count_classes/_print_analysis)
+ L597-630 (_find_latest_analysis)。下游 `from .port import analyze_repo` 经壳 re-export 透传。
"""
import os
import re
import json
from datetime import datetime

from .config import ARCHIVES_DIR
from .utils import print_status, timestamp, log_json
from .io_helpers import save_text, load_text
from .cmd import run_cmd


# ================================================================
#  常量 (拆分阶段2 下沉: 原留 port.py 壳, 现 port_analysis 主用)
# ================================================================

_PORTS_DIR = os.path.join(ARCHIVES_DIR, "_port_analysis")

# Java/Kotlin 文件扩展名 (port_skeleton 亦用, 经 from .port_analysis import _JAVA_EXT)
_JAVA_EXT = (".java", ".kt", ".kts")
_CJ_EXT = (".cj", ".cangjie")


# ================================================================
#  1. 分析远程仓库结构
# ================================================================

def analyze_repo(repo_url, output_dir=None):
    """克隆远程仓库并分析 Java/Kotlin 模块结构

    返回:
        dict: {
            "repo": "https://...",
            "modules": [
                {
                    "name": "core",
                    "path": "core/src/main/java",
                    "files": ["Foo.java", "Bar.kt"],
                    "package": "com.example.core",
                    "class_count": 5,
                    "has_tests": True,
                }
            ],
            "total_files": 42,
            "total_modules": 3,
        }
    """
    if not output_dir:
        repo_name = repo_url.rstrip("/").split("/")[-1].replace(".git", "")
        output_dir = os.path.join(_PORTS_DIR, repo_name)

    if os.path.exists(output_dir):
        print_status(f"分析目录已存在: {output_dir}", "INFO")
    else:
        print_status(f"克隆仓库: {repo_url}", "STEP")
        clone_timeout = int(os.environ.get("CJC_CLONE_TIMEOUT", "300"))
        result = run_cmd(["git", "clone", "--depth", "1", repo_url, output_dir], timeout=clone_timeout)
        if not result["success"]:
            print_status(f"克隆失败: {result['stderr'][:200]}", "ERROR")
            return None

    print_status(f"分析模块结构: {output_dir}", "STEP")

    modules = []
    total_files = 0
    seen = set()

    for root, dirs, files in os.walk(output_dir):
        # 跳过 .git, target, build
        dirs[:] = [d for d in dirs if not d.startswith('.') and d not in ('target', 'build', 'node_modules', '__pycache__')]

        java_files = [f for f in files if f.endswith(_JAVA_EXT)]
        if not java_files:
            continue

        # 推断模块名
        rel_path = os.path.relpath(root, output_dir)
        path_parts = rel_path.split(os.sep)
        module_name = "main"
        for i, part in enumerate(path_parts):
            if part in ("src",):
                # src/main/java/com/example/foo → 向上取模块名
                if i + 1 < len(path_parts) and path_parts[i + 1] in ("main", "test"):
                    module_name = path_parts[i - 1] if i > 0 else "main"
                break
        if rel_path == ".":
            module_name = "root"

        # 推断包名
        package = _infer_package(root, java_files)

        # 去重
        key = f"{module_name}:{rel_path}"
        if key in seen:
            continue
        seen.add(key)

        module = {
            "name": module_name,
            "path": rel_path,
            "files": java_files,
            "file_count": len(java_files),
            "class_count": _count_classes(root, java_files),
            "package": package,
            "has_tests": "test" in rel_path or any("test" in f.lower() for f in java_files),
            "is_test": "test" in rel_path,
        }
        modules.append(module)
        total_files += len(java_files)

    # 保存分析结果
    result = {
        "repo": repo_url,
        "_clone_dir": output_dir,
        "analyzed_at": timestamp(),
        "total_files": total_files,
        "total_modules": len(modules),
        "modules": modules,
    }

    report_path = os.path.join(_PORTS_DIR, f"_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
    save_text(report_path, json.dumps(result, ensure_ascii=False, indent=2))

    _print_analysis(result)

    return result


def _infer_package(root, java_files):
    """从 Java 文件的 package 语句推断包名"""
    for f in java_files[:5]:
        try:
            content = open(os.path.join(root, f), 'r', encoding='utf-8').read()
            m = re.search(r'^package\s+([a-zA-Z0-9_.]+)\s*;', content, re.MULTILINE)
            if m:
                return m.group(1)
        except (UnicodeDecodeError, OSError) as e:
            log_json("port_warn", {"action": "infer_package", "file": f, "error": str(e)})
            continue
    return ""


def _count_classes(root, java_files):
    """统计 Java 文件中的 class 定义数"""
    count = 0
    for f in java_files[:20]:
        try:
            content = open(os.path.join(root, f), 'r', encoding='utf-8').read()
            count += len(re.findall(r'(?:public\s+)?(?:class|interface|enum)\s+\w+', content))
        except (UnicodeDecodeError, OSError) as e:
            log_json("port_warn", {"action": "count_classes", "file": f, "error": str(e)})
            count += 1
    return max(count, len(java_files))


def _print_analysis(result: dict) -> None:
    """打印分析结果"""
    print(f"\n  📦 仓库分析报告")
    print(f"  {'─' * 50}")
    print(f"  URL:  {result['repo']}")
    print(f"  文件: {result['total_files']} 个 Java/Kotlin 文件")
    print(f"  模块: {result['total_modules']} 个\n")

    for m in result["modules"]:
        test_tag = " 🧪" if m["has_tests"] else ""
        print(f"  [{m['name']}]{test_tag}")
        print(f"    路径:    {m['path']}")
        print(f"    包:      {m['package']}")
        print(f"    类:      {m['class_count']} 个")
        print(f"    文件数:  {m['file_count']}")
        # 前 5 个文件
        for f in m["files"][:5]:
            print(f"      · {f}")
        if len(m["files"]) > 5:
            print(f"      · ... (+{len(m['files']) - 5})")
        print()


# ================================================================
#  分析结果检索 (port_cli.cmd_port 经壳调用)
# ================================================================

def _find_latest_analysis(project_id: str) -> None:
    """查找与项目名相关的最近分析结果"""
    project_name = project_id.split("/")[-1]
    # 从项目名推断仓库名
    repo_names = [
        project_name.replace("4cj", ""),
        project_name,
    ]

    # 扫描 _PORTS_DIR 下的分析结果
    if not os.path.isdir(_PORTS_DIR):
        return None

    for fn in sorted(os.listdir(_PORTS_DIR), reverse=True):
        if fn.startswith("_analysis_"):
            try:
                data = json.loads(load_text(os.path.join(_PORTS_DIR, fn)))
                if data.get("repo"):
                    repo_name = data["repo"].rstrip("/").split("/")[-1].replace(".git", "")
                    if any(r in repo_name for r in repo_names):
                        return data
            except (json.JSONDecodeError, OSError, KeyError) as e:
                log_json("port_warn", {"action": "find_existing_analysis", "file": fn, "error": str(e)})
                continue

    # 找不到: 詹试用最后一个分析结果
    analysis_files = sorted([f for f in os.listdir(_PORTS_DIR) if f.startswith("_analysis_")], reverse=True)
    if analysis_files:
        try:
            return json.loads(load_text(os.path.join(_PORTS_DIR, analysis_files[0])))
        except (OSError, ValueError) as e:
            log_json("port_warn", {"action": "load_analysis_cache", "file": analysis_files[0], "error": str(e)})

    return None


# ================================================================
#  清单与状态 (原 port.py L490-529, 与 _find_latest_analysis 同属检索)
# ================================================================

def list_ports():
    """列出所有待移植/已移植项目"""
    ports = []

    # 扫描 archives/ 下的项目
    if os.path.isdir(ARCHIVES_DIR):
        for ns in sorted(os.listdir(ARCHIVES_DIR)):
            ns_path = os.path.join(ARCHIVES_DIR, ns)
            if not os.path.isdir(ns_path) or ns.startswith(".") or ns == "standard":
                continue
            for proj in sorted(os.listdir(ns_path)):
                proj_path = os.path.join(ns_path, proj)
                if not os.path.isdir(proj_path):
                    continue
                # 检查是否有 G5_MAPPING
                has_mapping = False
                for ver in os.listdir(proj_path):
                    ver_path = os.path.join(proj_path, ver)
                    if os.path.isdir(ver_path) and os.path.exists(os.path.join(ver_path, "G5_MAPPING.md")):
                        has_mapping = True
                        break
                ports.append({
                    "id": f"{ns}/{proj}",
                    "has_mapping": has_mapping,
                })

    # 扫描 _port_analysis 下的待分析项目
    if os.path.isdir(_PORTS_DIR):
        for fn in os.listdir(_PORTS_DIR):
            if fn.startswith("_analysis_") or fn.startswith("."):
                continue
            if os.path.isdir(os.path.join(_PORTS_DIR, fn)):
                if not any(p["id"].endswith(fn) for p in ports):
                    ports.append({
                        "id": fn,
                        "has_mapping": False,
                        "pending_analysis": True,
                    })

    return ports
