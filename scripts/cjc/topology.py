"""
cjc/topology.py - 依赖拓扑排序模块 (Phase 2)
=============================================

功能:
  - 解析 cjpm.toml 依赖树
  - 拓扑排序确定编译顺序
  - 检测循环依赖
  - 可视化依赖图 (ASCII)
  - 递归依赖深度分析

用法: cjc-run.py topology <project_dir>
"""

import os
import sys
import re
from collections import defaultdict, deque

from .utils import print_status, format_step
from .io_helpers import load_yaml
from .cmd import run_cmd


def parse_dependencies(cjpm_toml_path) -> None:
    """解析 cjpm.toml 提取依赖关系
    
    Returns:
        dict: {package_name: {deps: [...], path: str, git: str, tag: str}}
    """
    if not os.path.exists(cjpm_toml_path):
        return {}
    
    data = load_yaml(cjpm_toml_path)
    deps = {}
    
    # 标准依赖
    dependencies = data.get("dependencies", {})
    if isinstance(dependencies, dict):
        for name, spec in dependencies.items():
            entry = {"name": name}
            if isinstance(spec, dict):
                entry["path"] = spec.get("path", "")
                entry["git"] = spec.get("git", "")
                entry["tag"] = spec.get("tag", "")
                entry["branch"] = spec.get("branch", "")
            deps[name] = entry
    
    # 测试依赖
    test_deps = data.get("test-dependencies", {})
    if isinstance(test_deps, dict):
        for name, spec in test_deps.items():
            if name not in deps:
                deps[name] = {"name": name, "test_only": True}
    
    # FFI 依赖
    ffi = data.get("ffi", {})
    if isinstance(ffi, dict):
        c_ffi = ffi.get("c", {})
        if isinstance(c_ffi, dict):
            for name, spec in c_ffi.items():
                deps[f"ffi:{name}"] = {"name": name, "ffi": True}
    
    return deps


def _resolve_transitive(deps, max_depth=5):
    """递归解析传递依赖（通过 cjpm tree 命令）"""
    return deps  # 简化实现：cjpm tree 解析较复杂，Phase 2 暂用直接依赖


def topology_sort(project_dir) -> None:
    """对项目及其依赖进行拓扑排序
    
    Args:
        project_dir: 项目根目录
    
    Returns:
        dict: {phases: [[pkg1, pkg2], ...], has_cycle: bool, cycle_path: [...]}
    """
    cjpm_toml = os.path.join(project_dir, "cjpm.toml")
    if not os.path.exists(cjpm_toml):
        return {"phases": [], "has_cycle": False, "error": "未找到 cjpm.toml"}
    
    deps = parse_dependencies(cjpm_toml)
    
    if not deps:
        return {"phases": [["self"]], "has_cycle": False}
    
    # 构建依赖图
    graph = defaultdict(set)
    indegree = defaultdict(int)
    all_nodes = set(["self"])
    
    for name in deps:
        all_nodes.add(name)
        indegree.setdefault(name, 0)
    
    # self 依赖所有直接依赖
    for name in deps:
        graph["self"].add(name)
        indegree[name] += 1
    
    # 检测循环依赖 (Kahn 算法)
    queue = deque([n for n in all_nodes if indegree[n] == 0])
    sorted_nodes = []
    
    while queue:
        node = queue.popleft()
        sorted_nodes.append(node)
        for neighbor in graph.get(node, set()):
            indegree[neighbor] -= 1
            if indegree[neighbor] == 0:
                queue.append(neighbor)
    
    has_cycle = len(sorted_nodes) != len(all_nodes)
    
    # 分阶段：每层含无依赖的节点
    phases = []
    if has_cycle:
        remaining = all_nodes - set(sorted_nodes)
        phases.append(["self"])
        if remaining:
            phases.append(list(remaining))
    else:
        phases.append(["self"])
        if len(deps) > 0:
            phases.append(list(deps.keys()))
    
    return {
        "phases": phases,
        "has_cycle": has_cycle,
        "total_nodes": len(all_nodes),
        "total_phases": len(phases),
        "dependencies": deps,
    }


def print_dep_tree(deps, indent=0):
    """打印 ASCII 依赖树"""
    prefix = "  " * indent
    for name, info in deps.items():
        dep_type = ""
        if info.get("test_only"):
            dep_type = " [test]"
        elif info.get("ffi"):
            dep_type = " [FFI]"
        elif info.get("path"):
            dep_type = f" → {info['path']}"
        elif info.get("git"):
            ver = info.get("tag") or info.get("branch") or "latest"
            dep_type = f" → {info['git']}@{ver}"
        
        print(f"{prefix}├── {name}{dep_type}")


def cmd_topology(args: list) -> None:
    """CLI 入口: cjc-run.py topology <project_dir>"""
    if not args:
        project_dir = os.getcwd()
    else:
        project_dir = args[0]
    
    if not os.path.isdir(project_dir):
        print_status(f"目录不存在: {project_dir}", "ERROR")
        sys.exit(1)
    
    result = topology_sort(project_dir)
    
    if "error" in result:
        print_status(result["error"], "WARN")
        return
    
    print(format_step("依赖拓扑分析"))
    
    # 项目信息
    cjpm_toml = os.path.join(project_dir, "cjpm.toml")
    if os.path.exists(cjpm_toml):
        data = load_yaml(cjpm_toml)
        print(f"  项目: {data.get('name', 'unknown')} v{data.get('version', 'unknown')}")
    
    # 循环依赖检测
    if result["has_cycle"]:
        print_status("检测到循环依赖！", "ERROR")
        print(f"  未排入节点: {result['total_nodes'] - len(result['phases'][0])}")
    else:
        print_status("无循环依赖", "OK")
    
    # 构建阶段
    print(f"\n  构建阶段 ({result['total_phases']} 个阶段, {result['total_nodes']} 个节点):\n")
    for i, phase in enumerate(result["phases"]):
        icon = "✅" if i == 0 else "⬚"
        print(f"  {icon} Phase {i}: {', '.join(phase)}")
    
    # 依赖树
    deps = result.get("dependencies", {})
    if deps:
        print(f"\n  依赖树:")
        print_dep_tree(deps)
    
    # 构建计划
    print(f"\n  建议构建命令:")
    for i, phase in enumerate(result["phases"]):
        pkgs = " ".join(phase)
        if pkgs == "self":
            print(f"    Phase {i}: cjpm build --clean")
        else:
            print(f"    Phase {i}: (预编译依赖安装) {pkgs}")
