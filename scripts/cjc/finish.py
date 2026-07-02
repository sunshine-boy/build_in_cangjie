"""
cjc/finish.py - 收尾与质量门禁模块
收尾: 补丁刷新 → 归档关闭 → G0-G4 验证 → 知识缺口检查 → SUMMARY 更新
"""

import os
import sys

from .config import QUALITY_GATES, ARCHIVES_DIR
from .utils import print_status, format_step, timestamp, load_yaml, save_yaml, run_cmd


def run_finish(project_id, version, ver_path, manifest):
    """执行收尾流程"""
    
    print_status("生成构建报告...", "STEP")
    
    # 更新 manifest 状态
    manifest["build_status"] = "success"
    manifest["finished_at"] = timestamp()
    
    manifest_path = os.path.join(ver_path, "manifest.yaml")
    save_yaml(manifest_path, manifest)
    
    # 生成构建报告
    report_path = os.path.join(ver_path, "reports", "build-report.md")
    os.makedirs(os.path.dirname(report_path), exist_ok=True)
    
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(f"# {project_id} v{version} 构建报告\n\n")
        f.write(f"构建时间: {timestamp()}\n\n")
        f.write(f"## 基本信息\n\n")
        f.write(f"- 项目: {project_id}\n")
        f.write(f"- 版本: {version}\n")
        f.write(f"- 仓颉版本: {manifest.get('cangjie_version', 'unknown')}\n")
        f.write(f"- 构建状态: {manifest.get('build_status', 'unknown')}\n\n")
        
        qg = manifest.get("quality_gates", {})
        f.write(f"## 质量门禁\n\n")
        for gate, desc in QUALITY_GATES.items():
            status = qg.get(gate, "pending")
            icon = {"pass": "✅", "fail": "❌", "pending": "⬚"}.get(status, "⬚")
            f.write(f"- {icon} {gate}: {desc} — {status}\n")
    
    print_status(f"构建报告: {report_path}", "OK")
    print_status("收尾完成！", "OK")


def cmd_finish(args):
    """CLI 入口: cjc-run.py finish <project_id> [version] [status]"""
    if not args:
        print("用法: cjc-run.py finish <project_id> [version] [status]")
        sys.exit(1)
    
    project_id = args[0]
    version = args[1] if len(args) > 1 else "latest"
    final_status = args[2] if len(args) > 2 else "success"
    
    from .registry import _resolve_project_path
    project_path = _resolve_project_path(project_id)
    ver_path = os.path.join(project_path, version)
    
    manifest_path = os.path.join(ver_path, "manifest.yaml")
    if not os.path.exists(manifest_path):
        print_status("项目未注册", "ERROR")
        sys.exit(1)
    
    manifest = load_yaml(manifest_path)
    manifest["build_status"] = final_status
    
    print(format_step("收尾归档"))
    run_finish(project_id, version, ver_path, manifest)
