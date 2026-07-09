#!/usr/bin/env python3
"""
build_in_cangjie - 仓颉语言 AI 智能化编译与移植框架
====================================================
唯一 CLI 入口，零外部依赖。

用法:
  cjc-run.py init <project> <version>            注册新项目
  cjc-run.py init <project> <version> --template=lib|cli|ffi  从模板脚手架创建项目 (D1)
  cjc-run.py status <project>                    查看构建状态
  cjc-run.py build <project> [version]           完整 11 步构建
  cjc-run.py build <project> --resume-from=StepN  从中断点恢复
  cjc-run.py resolve-deps <project>              查看依赖
  cjc-run.py resolve-deps --install <project>     安装缺失依赖
  cjc-run.py pre-scan <project>                  预编译风险扫描
  cjc-run.py test <project>                      运行测试
  cjc-run.py lint <project>                      运行静态检查
  cjc-run.py cov <project>                       生成覆盖率报告
  cjc-run.py package <project>                   打包
  cjc-run.py finish <project> [status]           收尾归档
  cjc-run.py engine "<error>"                    错误匹配
  cjc-run.py graph add --draft                   添加知识图谱草稿
  cjc-run.py graph list                          列出所有知识条目
  cjc-run.py dispatch plan|run|status <proj...>  批量调度 (Phase 3 并行)
  cjc-run.py verify-build <project> [--rework=N] 运行 G0-G5 质量门禁 (v2 含打回)
  cjc-run.py install <package> [version]          安装预编译包
  cjc-run.py refresh-patch <project> [version]    补丁管线（--auto/--list/--apply/--check）
  cjc-run.py corpus sync|search|status            CangjieCorpus RAG 知识源管理
  cjc-run.py skills sync|list|use|inject|resolve  CangjieSkills 技能管理 (v2 动态解析)
  cjc-run.py skills create|export|install|info|search  技能市场: 创建/导出/安装/详情/搜索 (B2)
  cjc-run.py track <work_dir> [snapshot|scan]     源码编辑追踪
  cjc-run.py workflow-check [project] [--skip-rework] W1-W5 工作流合规检查 (v2 含打回协议)
  cjc-run.py summary                              自动生成 SUMMARY.md
  cjc-run.py metrics [report|anomalies|history]   构建耗时分析与异常检测
  cjc-run.py dashboard [output_path]              HTML 构建仪表盘
  cjc-run.py serve [--port=8765] [--poll=5]       实时监控服务 (SSE)
  cjc-run.py ci-init [--workflow=ci|release]     生成 GitHub Actions 模板
  cjc-run.py plugin list|info|enable|disable      插件市场管理
  cjc-run.py plugin install|search|create          插件市场: 安装/搜索/创建 (D3)

  === C1 远程构建缓存 (v12) ===
  cjc-run.py cache [status|push|pull|check]       本地/远程构建缓存管理

  === C4 文件级增量构建 (v12) ===
  cjc-run.py incremental check|save|report|graph <project>  文件级增量: 仅重编变更及受影响编译单元

  === F2 构建失败根因分类 (v12) ===
  cjc-run.py root-cause <project> [version]    分析构建失败根因
  cjc-run.py root-cause analyze <step> "<err>"  直接分析错误

  === F6 一键回滚 (v12) ===
  cjc-run.py rollback <project> [version] [--list]  回滚到上次构建前状态

  === F4 AI 自动修复 (v12) ===
  cjc-run.py auto-fix "<error>" [--context=<file>]  AI 生成编译错误修复建议
  cjc-run.py auto-fix --status                      查看 LLM 配置状态

  === D2 TPC 移植自动化 (v12) ===
  cjc-run.py port analyze|scaffold|plan|list   Java/Kotlin → Cangjie 移植脚手架

  === E4 构建溯源 (v12) ===
  cjc-run.py trace <artifact> [--sha256|list]  反查产物来源（项目/版本/平台/补丁/manifest）

  === A2 自动学习闭环 (v12) ===
  cjc-run.py auto-learn [list|drafts]             查看待处理的引擎未命中记录/自动生成的草稿

  === A3 知识图谱健康度量 (v12) ===
  cjc-run.py kg-health [metrics|lookups|outcomes] 查看知识图谱覆盖率/衰减率/准确率

  === A4 跨项目知识迁移 (v12) ===
  cjc-run.py kg-cluster [list|info|similar|query|preload]  条目聚类、相似推荐、跨项目预加载
  cjc-run.py kg-cluster auto             自动触发跨项目知识迁移

  === 子Agent 协作框架 (v2) ===
  cjc-run.py agent spawn <project> [version]     生成子Agent上下文（含SKILL注入+技能解析）
  cjc-run.py agent dispatch <proj1> [proj2...]   委派子Agent并行编译并汇总
  cjc-run.py agent report <project> [version]    子Agent结果上报
  cjc-run.py agent collect [task-id...]          主Agent汇总检查 G0-G5，不合格打回
  cjc-run.py agent status                        查看所有子任务状态
  cjc-run.py agent topology                      Agent 拓扑视图 (B1)
  cjc-run.py agent memory [stats|recall|list]    Agent 记忆持久化 (B3)
  cjc-run.py agent super-collect                 跨分区超级汇总 (B4 多主Agent)

  === 兼容/旧版 ===
  cjc-run.py atomcode <context>                   AtomCode Agent 上下文注入 (内部命令)

  === P1 版本与CHANGELOG管理 ===
  cjc-run.py version [bump|set|show]             版本号管理 (bump major/minor/patch)
  cjc-run.py changelog generate [--since=<tag>]  从 git log 自动生成 CHANGELOG
  cjc-run.py changelog show                      查看 CHANGELOG 摘要

  === P1 archives/ 磁盘管理 ===
  cjc-run.py archives cleanup [--days=N] [--dry-run]  清理过期构建产物
  cjc-run.py archives status                     查看 archives 磁盘占用

  === P1 知识图谱同步 ===
  cjc-run.py kg-sync status|push|pull|stats      同步知识图谱到远程仓库

  === P1 cj-pkgs 预编译包管理 ===
  cjc-run.py cj-pkgs list                        列出可用预编译包
  cjc-run.py cj-pkgs install <pkg> [version]     安装预编译包
  cjc-run.py cj-pkgs git-push [--push]           提交并推送 cj-pkgs 变更
  cjc-run.py cj-pkgs push|pull|exists <url>      cj-pkgs:// 协议缓存管理

  === P2 批量并行编译 (dispatch) ===
  cjc-run.py dispatch plan|run|status <proj...>  批量调度 (Phase 3 并行)

  === P3 SBOM 聚合管理 ===
  cjc-run.py sbom collect [--output=path]        收集所有项目的 SBOM
  cjc-run.py sbom summary                        生成 SBOM 聚合摘要
  cjc-run.py sbom list                           列出所有 SBOM 文件

  === P4 D5 文档自动生成 ===
  cjc-run.py docgen <project> [version]          从源码自动生成项目文档

  === P4 D4 HarmonyOS 适配 ===
  cjc-run.py adapt-hos <project_path>            适配 HarmonyOS 项目结构

  === P4 D3 任务分解 ===
  cjc-run.py decompose <project>                 适配任务自动分解
"""

import sys
import os
import importlib

# Ensure scripts/ is on path
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(SCRIPT_DIR, "scripts"))

# === 命令注册表 ===
# 格式: "命令名": ("模块路径", "函数名")
# 新增命令只需在此处加一行，无需改动分发逻辑。
COMMANDS = {
    # 项目管理
    "init":           ("cjc.registry",        "cmd_init"),
    "status":         ("cjc.registry",        "cmd_status"),
    "build":          ("cjc.driver",          "cmd_build"),
    "resolve-deps":   ("cjc.dependency",      "cmd_resolve_deps"),
    "pre-scan":       ("cjc.pre_scan",        "cmd_pre_scan"),
    "test":           ("cjc.runner",          "cmd_test"),
    "lint":           ("cjc.runner",          "cmd_lint"),
    "cov":            ("cjc.runner",          "cmd_cov"),
    "package":        ("cjc.package_builder", "cmd_package"),
    "finish":         ("cjc.finish",          "cmd_finish"),
    # 智能诊断
    "engine":         ("cjc.engine_v2",       "cmd_engine_v2"),
    "graph":          ("cjc.knowledge",       "cmd_graph"),
    # 多平台
    "platform":       ("cjc.platform",        "cmd_platform"),
    "topology":       ("cjc.topology",        "cmd_topology"),
    # AI Agent
    "agent":          ("cjc.agent_runner",    "cmd_agent"),
    "atomcode":       ("cjc.atomcode_runner", "cmd_atomcode"),
    # 批量调度
    "dispatch":       ("cjc.dispatch_v2",     "cmd_dispatch_v2"),
    # 质量门禁
    "verify-build":   ("cjc.verify",          "cmd_verify_build"),
    # 补丁 / 依赖 / 分发
    "install":        ("cjc.installer",       "cmd_install"),
    "refresh-patch":  ("cjc.patch_pipeline",  "cmd_refresh_patch"),
    "corpus":         ("cjc.corpus_rag",      "cmd_corpus"),
    "skills":         ("cjc.skills_manager",  "cmd_skills"),
    "track":          ("cjc.edit_tracker",    "cmd_track"),
    "workflow-check": ("cjc.workflow_checks", "cmd_workflow_check"),
    # 可观测性
    "summary":        ("cjc.summary",         "cmd_summary"),
    "metrics":        ("cjc.build_metrics",   "cmd_metrics"),
    "dashboard":      ("cjc.dashboard",       "cmd_dashboard"),
    "serve":          ("cjc.live_server",     "cmd_serve"),
    # CI / 插件
    "ci-init":        ("cjc.ci_generator",    "cmd_ci_init"),
    "plugin":         ("cjc.plugin_manager",  "cmd_plugin"),
    # C1 远程构建缓存
    "cache":          ("cjc.remote_cache",     "cmd_cache"),
    # C4 文件级增量构建
    "incremental":    ("cjc.incremental_cache","cmd_incremental"),
    # D2 TPC 移植自动化
    "port":           ("cjc.port",            "cmd_port"),
    # D3 任务拆解 (Phase 0: 适配任务自动分解)
    "decompose":      ("cjc.decomposer",      "cmd_decompose"),
    # D4 HarmonyOS 项目适配器
    "adapt-hos":      ("cjc.harmonyos_adapter","cmd_adapt_harmonyos"),
    # D5 文档自动生成 (docgen)
    "docgen":         ("cjc.docgen",          "cmd_docgen"),
    # E4 构建溯源
    "trace":          ("cjc.trace",           "cmd_trace"),
    # F2 根因分类器
    "root-cause":     ("cjc.root_cause",      "cmd_root_cause"),
    # F6 一键回滚
    "rollback":       ("cjc.rollback",        "cmd_rollback"),
    # F4 AI 自动修复
    "auto-fix":       ("cjc.auto_fix",        "cmd_auto_fix"),
    # cj-pkgs 预编译包管理 (push/pull/exists/install/list)
    "cj-pkgs":        ("cjc.cj_pkgs_cli",      "cmd_cj_pkgs"),
    # P1-6 版本号自动管理
    "version":        ("cjc.version_mgr",       "cmd_version"),
    # P1-5 CHANGELOG 自动更新
    "changelog":      ("cjc.changelog_gen",     "cmd_changelog"),
    # P1-8 archives 目录清理
    "archives":       ("cjc.archives_cleanup",  "cmd_archives"),
    # P3-18 SBOM 聚合上传
    "sbom":           ("cjc.sbom_collector",    "cmd_sbom"),
    # P1-10 知识图谱同步
    "kg-sync":        ("cjc.kg_sync",           "cmd_kg_sync"),
    # A2 自动学习闭环
    "auto-learn":     ("cjc.auto_learn",      "cmd_auto_learn"),
    # A3 知识图谱健康度量
    "kg-health":      ("cjc.kg_health",       "cmd_kg_health"),
    # A4 跨项目知识迁移
    "kg-cluster":     ("cjc.kg_cluster",      "cmd_kg_cluster"),
}


def print_usage():
    print(__doc__)


def dispatch(cmd, args):
    """根据命令名延迟加载模块并调用对应函数。"""
    module_path, fn_name = COMMANDS[cmd]
    module = importlib.import_module(module_path)
    fn = getattr(module, fn_name)
    fn(args)


def main():
    if len(sys.argv) < 2:
        print_usage()
        sys.exit(1)

    cmd = sys.argv[1]
    args = sys.argv[2:]

    if cmd in ("--help", "-h", "help"):
        print_usage()
        return

    if cmd not in COMMANDS:
        print(f"未知命令: {cmd}")
        print_usage()
        print(f"\n可用命令 ({len(COMMANDS)} 个): {', '.join(sorted(COMMANDS))}")
        sys.exit(1)

    try:
        dispatch(cmd, args)
    except ImportError as e:
        print(f"模块加载失败: {e}")
        print("请确保 scripts/cjc/ 目录完整。")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n⏹  已中断")
        sys.exit(130)
    except SystemExit:
        # 子命令已自行 sys.exit, 直接透传, 不走通用异常分支
        raise
    except Exception as e:
        # 顶层通用异常兜底: 避免裸 traceback 刷屏, 输出可读错误 + 类型
        import traceback
        print(f"\n❌ 执行失败 [{type(e).__name__}]: {e}")
        print(f"   命令: {cmd} {' '.join(args)}")
        print("\nTraceback (最近调用):")
        traceback.print_exc()
        print("\n如需结构化日志, 请检查 archives/*.jsonl 或运行 cjc-run.py metrics anomalies。")
        sys.exit(1)


if __name__ == "__main__":
    main()
