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
    
    # 模块清单 — 从 scripts/cjc/ 动态扫描（目录不存在则跳过）
    cjc_dir = os.path.join(PROJECT_ROOT, "scripts", "cjc")
    modules = []
    # 核心 CLI 入口
    modules.append(("CLI 入口", "cjc-run.py", "统一命令行入口"))
    # 动态扫描 scripts/cjc/*.py
    MODULE_DESC = {
        "config.py": ("配置", "全局常量与配置"),
        "utils.py": ("工具", "通用工具函数（日志/输出/HANDOFF）"),
        "io_helpers.py": ("IO 工具", "文件读写/原子追加/构建上下文"),
        "http.py": ("HTTP 工具", "HTTP GET/PUT/HEAD + 超时重试"),
        "cmd.py": ("命令执行", "subprocess 安全执行 + 工具检测"),
        "security.py": ("安全工具", "SHA256 / 安全解压 tar"),
        "registry.py": ("注册", "项目注册与状态管理"),
        "driver.py": ("驱动", "11 步构建管线引擎"),
        "pre_scan.py": ("预扫描", "构建前风险扫描（8 条规则）"),
        "engine.py": ("引擎 v1", "五阶段错误匹配引擎 (Phase 1)"),
        "engine_v2.py": ("引擎 v2", "增强版引擎 + RAG 兜底 (Phase 2)"),
        "package_builder.py": ("打包", "Strip + SHA256 + CycloneDX SBOM"),
        "installer.py": ("安装", "自托管注册中心 + install 命令"),
        "finish.py": ("收尾", "6 步收尾（补丁+归档+G0-G6+知识缺口+摘要+定稿）"),
        "verify.py": ("验证", "G0-G6 质量门禁 + 自动打回重做"),
        "patch_pipeline.py": ("补丁管线", "自动生成/管理/应用补丁"),
        "corpus_rag.py": ("Corpus RAG", "CangjieCorpus 全文检索+engine集成"),
        "vector_recall.py": ("向量召回", "char n-gram TF-IDF 向量召回"),
        "skills_manager.py": ("Skills 管理", "CangjieSkills 技能注入"),
        "skill_spec.py": ("技能市场", "技能市场 .skillspec (B2)"),
        "agent_runner.py": ("Agent 执行", "CangjieMagic DSL + 技能注入"),
        "agent_task.py": ("Agent 任务", "Agent 任务存储 + 分区管理"),
        "agent_topology.py": ("Agent 拓扑", "Agent 拓扑视图 (B1)"),
        "agent_memory.py": ("Agent 记忆", "Agent 记忆持久化 (B3)"),
        "decomposer.py": ("任务拆解", "D3 适配任务→8-11 子任务"),
        "atomcode_runner.py": ("AtomCode", "AtomCode Skill 上下文"),
        "edit_tracker.py": ("编辑追踪", "源码变更追踪（快照→对比→manifest）"),
        "workflow_checks.py": ("工作流检查", "W1-W5 工作流合规"),
        "kb_quality.py": ("知识质量", "知识图谱校验/升级/度量"),
        "kg_health.py": ("KG 健康", "KG 健康度量（覆盖率/衰减率/准确率）"),
        "kg_cluster.py": ("知识聚类", "跨项目知识迁移 (A4)"),
        "build_metrics.py": ("构建指标", "构建耗时分析 + 耗时预测 + 并行效率"),
        "dashboard.py": ("仪表盘", "HTML 可视化 Gantt 图/热力图"),
        "live_server.py": ("实时服务", "SSE 实时推送"),
        "port.py": ("移植", "TPC 移植自动化 (D2)"),
        "trace.py": ("溯源", "构建溯源 (E4)"),
        "runner.py": ("执行器", "构建执行器"),
        "parallel.py": ("并行", "ThreadPoolExecutor 并行组"),
        "cache.py": ("缓存", "步骤级增量 hash + 源码级构建缓存"),
        "incremental_cache.py": ("增量缓存", "文件级+符号级增量 (C4)"),
        "remote_cache.py": ("远程缓存", "远程构建缓存 (C1)"),
        "plugin_loader.py": ("插件加载", "plugins/ 外部步骤自动发现"),
        "plugin_manager.py": ("插件管理", "插件市场管理 (D3)"),
        "root_cause.py": ("根因分析", "构建失败根因分类 (F2)"),
        "rollback.py": ("回滚", "一键回滚 (F6)"),
        "auto_fix.py": ("自动修复", "AI 自动修复 (F4)"),
        "auto_learn.py": ("自动学习", "自动学习闭环 (A2)"),
        "topology.py": ("拓扑排序", "Kahn 拓扑排序"),
        "dependency.py": ("依赖解析", "cjpm.toml 依赖解析"),
        "platform.py": ("平台检测", "四平台自动检测 + 交叉编译"),
        "dispatch_v2.py": ("批量调度", "并行批量调度 + 远程分发"),
        "summary.py": ("总结", "SUMMARY.md 自动生成"),
        "ci_generator.py": ("CI 生成", "GitHub Actions 模板生成"),
        "config.py": ("配置", "全局常量与 BUILD_STEPS"),
        "knowledge.py": ("知识", "知识图谱读写"),
    }
    if os.path.isdir(cjc_dir):
        for fname in sorted(os.listdir(cjc_dir)):
            if fname.endswith(".py") and not fname.startswith("_"):
                if fname in MODULE_DESC:
                    name, desc = MODULE_DESC[fname]
                    modules.append((name, f"scripts/cjc/{fname}", desc))
                else:
                    # 未在描述表中的模块，自动生成条目
                    name = fname.replace(".py", "").replace("_", " ").title()
                    modules.append((name, f"scripts/cjc/{fname}", ""))
    
    # CI 脚本
    modules.append(("CI 环境初始化", "ci/cangjie/setup.sh", "环境初始化"))
    modules.append(("CI 构建验证", "ci/cangjie/build_and_test.sh", "构建与验证"))
    modules.append(("CI 产物上传", "ci/cangjie/upload.sh", "产物上传"))
    
    # 读取 VERSION 文件
    version_path = os.path.join(PROJECT_ROOT, "VERSION")
    try:
        with open(version_path, "r") as f:
            version_str = f.read().strip()
    except Exception:
        version_str = "12.2.0"
    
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
    lines.append(f"| 版本 | **v{version_str}** |")
    lines.append(f"| 核心模块 | {len(modules)} 个 |")
    all_versions = sum(len(p["versions"]) for p in projects)
    lines.append(f"| 已收录项目 | {len(projects)} 个 / {all_versions} 个版本 |")
    lines.append(f"| 知识图谱条目 | {len(entries)} 条 |")
    lines.append(f"| 质量门禁 | G0-G6（含自动打回重做） |")
    lines.append(f"| 构建步骤 | 11 步管线 + 6 步收尾 |")
    lines.append(f"| 外部依赖 | 零（仅 pytest + pyyaml） |")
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


def cmd_summary(args: list) -> None:
    """CLI 入口: cjc-run.py summary"""
    print(format_step("自动生成 SUMMARY.md"))
    generate_summary()
