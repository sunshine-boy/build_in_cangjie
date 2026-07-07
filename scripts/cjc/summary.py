"""
cjc/summary.py — SUMMARY.md 自动生成
======================================
扫描 archives/ 目录，自动生成兼容性总览和统计。

参考: build_in_harmonyos scripts/ohc/summary.py
"""

import os
import sys
from datetime import datetime
from collections import Counter, defaultdict

from .config import PROJECT_ROOT, ARCHIVES_DIR, GRAPH_DIR
from .utils import print_status, format_step, timestamp
from .io_helpers import load_yaml


def generate_summary():
    """扫描 archives/ 和 knowledge/ 生成 SUMMARY.md"""
    
    # 收集所有项目
    projects = []
    for ns in os.listdir(ARCHIVES_DIR):
        ns_path = os.path.join(ARCHIVES_DIR, ns)
        if not os.path.isdir(ns_path) or ns.startswith("."):
            continue
        for proj in os.listdir(ns_path):
            proj_path = os.path.join(ns_path, proj)
            if not os.path.isdir(proj_path) or proj.startswith("."):
                continue
            
            # 收集版本
            versions = []
            for ver in os.listdir(proj_path):
                ver_path = os.path.join(proj_path, ver)
                if not os.path.isdir(ver_path) or ver.startswith("."):
                    continue
                manifest_path = os.path.join(ver_path, "manifest.yaml")
                if os.path.exists(manifest_path):
                    manifest = load_yaml(manifest_path)
                    versions.append({
                        "version": ver,
                        "status": manifest.get("build_status", "unknown"),
                        "cangjie_version": manifest.get("cangjie_version", ""),
                    })
            
            if versions:
                projects.append({
                    "namespace": ns,
                    "name": proj,
                    "path": f"archives/{ns}/{proj}",
                    "versions": versions,
                })
    
    # 收集知识图谱统计
    from .kg_index import load_index as _load_index
    entries = _load_index()
    cats = Counter(e.get("category", "unknown") for e in entries)
    
    # 模块清单
    modules = [
        ("CLI 入口", "cjc-run.py", "统一命令行入口"),
        ("配置", "scripts/cjc/config.py", "全局常量与配置"),
        ("工具", "scripts/cjc/utils.py", "通用工具函数"),
        ("注册", "scripts/cjc/registry.py", "项目注册与状态管理"),
        ("驱动", "scripts/cjc/driver.py", "10 步构建管线引擎"),
        ("预扫描", "scripts/cjc/pre_scan.py", "构建前风险扫描"),
        ("引擎", "scripts/cjc/engine.py", "五阶段错误匹配引擎 (Phase 1)"),
        ("引擎 v2", "scripts/cjc/engine_v2.py", "增强版引擎 + RAG 兜底 (Phase 2)"),
        ("打包", "scripts/cjc/package_builder.py", "打包归档"),
        ("收尾", "scripts/cjc/finish.py", "6 步收尾（含补丁管线）"),
        ("验证", "scripts/cjc/verify.py", "G0-G4 质量门禁"),
        ("补丁管线", "scripts/cjc/patch_pipeline.py", "自动生成/管理/应用补丁"),
        ("Corpus RAG", "scripts/cjc/corpus_rag.py", "CangjieCorpus 全文检索+engine集成"),
        ("Skills 管理", "scripts/cjc/skills_manager.py", "CangjieSkills 技能注入"),
        ("Agent 执行", "scripts/cjc/agent_runner.py", "CangjieMagic DSL + 技能注入"),
        ("编辑追踪", "scripts/cjc/edit_tracker.py", "源码变更追踪"),
        ("工作流检查", "scripts/cjc/workflow_checks.py", "W1-W4 工作流合规"),
        ("知识质量", "scripts/cjc/kb_quality.py", "知识图谱校验/升级/度量"),
        ("CI 环境初始化", "ci/cangjie/setup.sh", "环境初始化"),
        ("CI 构建验证", "ci/cangjie/build_and_test.sh", "构建与验证"),
        ("CI 产物上传", "ci/cangjie/upload.sh", "产物上传"),
    ]
    
    # 生成 SUMMARY.md
    lines = []
    lines.append(f"# SUMMARY.md — build_in_cangjie")
    lines.append("")
    lines.append(f"**自动生成时间**: {timestamp()}")
    lines.append("")
    lines.append("## 项目概览")
    lines.append("")
    lines.append("| 指标 | 数据 |")
    lines.append("|------|------|")
    lines.append(f"| 版本 | v1.0 (补丁管线/CI/RAG/Skills/Agent 完整增强) |")
    lines.append(f"| 核心模块 | {len(modules)} 个 |")
    all_versions = sum(len(p["versions"]) for p in projects)
    lines.append(f"| 已收录项目 | {len(projects)} 个 / {all_versions} 个版本 |")
    lines.append(f"| 知识图谱条目 | {len(entries)} 条 |")
    lines.append(f"| 质量门禁 | G0-G4 |")
    lines.append(f"| 构建步骤 | 10 步管线 + 6 步收尾 |")
    lines.append(f"| 外部依赖 | 零 |")
    lines.append("")
    
    lines.append("## 模块清单")
    lines.append("")
    lines.append("| 模块 | 文件 | 说明 |")
    lines.append("|------|------|------|")
    for mod_name, mod_file, mod_desc in modules:
        lines.append(f"| {mod_name} | `{mod_file}` | {mod_desc} |")
    lines.append("")
    
    lines.append("## 知识图谱分类统计")
    lines.append("")
    lines.append("| 类别 | 条目数 |")
    lines.append("|------|--------|")
    for cat, count in cats.most_common():
        lines.append(f"| {cat} | {count} |")
    lines.append(f"| **总计** | **{len(entries)}** |")
    lines.append("")
    
    if projects:
        lines.append("## 项目构建一览")
        lines.append("")
        lines.append("| 项目 | 版本 | 状态 |")
        lines.append("|------|------|------|")
        for p in sorted(projects, key=lambda x: x["namespace"] + x["name"]):
            for v in p["versions"]:
                status_icon = {
                    "success": "✅", "built": "🟢", "building": "🔄",
                    "registered": "⬜", "failed": "❌", "partial": "🟡",
                }.get(v["status"], "⬜")
                lines.append(f"| {p['namespace']}/{p['name']} | {v['version']} | {status_icon} {v['status']} |")
    
    lines.append("")
    lines.append("---")
    lines.append("*自动生成 by cjc-run.py summary*")
    
    content = "\n".join(lines) + "\n"
    summary_path = os.path.join(PROJECT_ROOT, "SUMMARY.md")
    
    with open(summary_path, "w", encoding="utf-8") as f:
        f.write(content)
    
    print_status(f"SUMMARY.md 已自动生成: {summary_path}", "OK")
    print_status(f"  项目: {len(projects)} 个, 版本: {all_versions} 个", "INFO")
    print_status(f"  知识图谱: {len(entries)} 条目", "INFO")
    return content


def cmd_summary(args):
    """CLI 入口: cjc-run.py summary"""
    print(format_step("自动生成 SUMMARY.md"))
    generate_summary()
