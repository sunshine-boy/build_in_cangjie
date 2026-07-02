"""
cjc/dispatch.py - 多任务调度
批量构建多个项目，自动依赖拓扑排序
"""

import os
import sys
from .utils import print_status, format_step


def _topology_sort(projects):
    """根据依赖关系拓扑排序（简化版：按字母序）"""
    # TODO: 真正的拓扑排序需要解析 cjpm.toml 依赖
    return sorted(projects)


def cmd_dispatch(args):
    """批量构建调度
    
    用法:
      cjc-run.py dispatch plan <proj1> [proj2...]   显示构建计划
      cjc-run.py dispatch status <proj1> [proj2...]  查看状态
    """
    if not args:
        print("用法: cjc-run.py dispatch plan <proj1> [proj2...]")
        sys.exit(1)
    
    cmd = args[0]
    projects = args[1:]
    
    if not projects:
        print("请指定至少一个项目")
        print("用法: cjc-run.py dispatch plan <proj1> [proj2...]")
        sys.exit(1)
    
    if cmd == "plan":
        print(format_step("批量构建计划"))
        
        sorted_projects = _topology_sort(projects)
        
        print(f"\n  构建计划 ({len(sorted_projects)} 个项目):\n")
        
        phases = {}
        phase_num = 0
        
        for proj in sorted_projects:
            if phase_num not in phases:
                phases[phase_num] = []
                phase_num += 1
            phases[0].append(proj)
        
        for phase, projs in phases.items():
            print(f"  Phase {phase}:")
            for p in projs:
                print(f"    → cjc-run.py build {p}")
        
        print(f"\n  并行度: Phase 0 可并行构建 {len(phases.get(0, []))} 个项目")
    
    elif cmd == "status":
        print(format_step("批量构建状态"))
        
        for proj in projects:
            from .registry import _resolve_project_path
            proj_path = _resolve_project_path(proj)
            
            if os.path.exists(proj_path):
                versions = [d for d in os.listdir(proj_path) 
                           if os.path.isdir(os.path.join(proj_path, d))]
                for ver in sorted(versions):
                    manifest_path = os.path.join(proj_path, ver, "manifest.yaml")
                    if os.path.exists(manifest_path):
                        import yaml
                        with open(manifest_path, "r") as f:
                            data = yaml.safe_load(f)
                        status = data.get("build_status", "unknown")
                        icon = {"success": "✅", "partial": "🟡", "failed": "❌"}.get(status, "⬚")
                        print(f"  {icon} {proj} v{ver} — {status}")
                    else:
                        print(f"  ⬚ {proj} v{ver}")
            else:
                print(f"  ❓ {proj} — 未注册")
    
    else:
        print(f"未知子命令: {cmd}")
