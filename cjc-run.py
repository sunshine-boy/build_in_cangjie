#!/usr/bin/env python3
"""
build_in_cangjie - 仓颉语言 AI 智能化编译与移植框架
====================================================
唯一 CLI 入口，零外部依赖。

用法:
  cjc-run.py init <project> <version>            注册新项目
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
  cjc-run.py track <work_dir> [snapshot|scan]     源码编辑追踪
  cjc-run.py workflow-check [project] [--skip-rework] W1-W5 工作流合规检查 (v2 含打回协议)
  cjc-run.py summary                              自动生成 SUMMARY.md
  cjc-run.py metrics [report|anomalies|history]   构建耗时分析与异常检测
  cjc-run.py dashboard [output_path]              HTML 构建仪表盘
  cjc-run.py serve [--port=8765] [--poll=5]       实时监控服务 (SSE)
  cjc-run.py ci-init [--workflow=ci|release]     生成 GitHub Actions 模板
  cjc-run.py plugin list|info|enable|disable      插件市场管理

  === 子Agent 协作框架 (v2) ===
  cjc-run.py agent spawn <project> [version]     生成子Agent上下文（含SKILL注入+技能解析）
  cjc-run.py agent dispatch <proj1> [proj2...]   委派子Agent并行编译并汇总
  cjc-run.py agent report <project> [version]    子Agent结果上报
  cjc-run.py agent collect [task-id...]          主Agent汇总检查 G0-G5，不合格打回
  cjc-run.py agent status                        查看所有子任务状态

  === 兼容/旧版 ===
  cjc-run.py engine-v1 "<error>"                  v1 引擎 (已废弃, 请用 engine)
  cjc-run.py atomcode <context>                   AtomCode Agent 上下文注入 (内部命令)
"""

import sys
import os

# Ensure scripts/ is on path
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(SCRIPT_DIR, "scripts"))


def print_usage():
    print(__doc__)


def main():
    if len(sys.argv) < 2:
        print_usage()
        sys.exit(1)

    cmd = sys.argv[1]
    args = sys.argv[2:]

    # Route to modules
    try:
        if cmd == "init":
            from cjc.registry import cmd_init
            cmd_init(args)
        elif cmd == "status":
            from cjc.registry import cmd_status
            cmd_status(args)
        elif cmd == "build":
            from cjc.driver import cmd_build
            cmd_build(args)
        elif cmd == "resolve-deps":
            from cjc.dependency import cmd_resolve_deps
            cmd_resolve_deps(args)
        elif cmd == "pre-scan":
            from cjc.pre_scan import cmd_pre_scan
            cmd_pre_scan(args)
        elif cmd == "test":
            from cjc.runner import cmd_test
            cmd_test(args)
        elif cmd == "lint":
            from cjc.runner import cmd_lint
            cmd_lint(args)
        elif cmd == "cov":
            from cjc.runner import cmd_cov
            cmd_cov(args)
        elif cmd == "package":
            from cjc.package_builder import cmd_package
            cmd_package(args)
        elif cmd == "finish":
            from cjc.finish import cmd_finish
            cmd_finish(args)
        elif cmd == "engine":
            from cjc.engine_v2 import cmd_engine_v2
            cmd_engine_v2(args)
        elif cmd == "engine-v1":
            from cjc.engine import cmd_engine
            cmd_engine(args)
        elif cmd == "platform":
            from cjc.platform import cmd_platform
            cmd_platform(args)
        elif cmd == "topology":
            from cjc.topology import cmd_topology
            cmd_topology(args)
        elif cmd == "agent":
            from cjc.agent_runner import cmd_agent
            cmd_agent(args)
        elif cmd == "atomcode":
            from cjc.atomcode_runner import cmd_atomcode
            cmd_atomcode(args)
        elif cmd == "graph":
            from cjc.knowledge import cmd_graph
            cmd_graph(args)
        elif cmd == "dispatch":
            from cjc.dispatch_v2 import cmd_dispatch_v2
            cmd_dispatch_v2(args)
        elif cmd == "verify-build":
            from cjc.verify import cmd_verify_build
            cmd_verify_build(args)
        elif cmd == "install":
            from cjc.installer import cmd_install
            cmd_install(args)
        elif cmd == "refresh-patch":
            from cjc.patch_pipeline import cmd_refresh_patch
            cmd_refresh_patch(args)
        elif cmd == "corpus":
            from cjc.corpus_rag import cmd_corpus
            cmd_corpus(args)
        elif cmd == "skills":
            from cjc.skills_manager import cmd_skills
            cmd_skills(args)
        elif cmd == "track":
            from cjc.edit_tracker import cmd_track
            cmd_track(args)
        elif cmd == "workflow-check":
            from cjc.workflow_checks import cmd_workflow_check
            cmd_workflow_check(args)
        elif cmd == "summary":
            from cjc.summary import cmd_summary
            cmd_summary(args)
        elif cmd == "metrics":
            from cjc.build_metrics import cmd_metrics
            cmd_metrics(args)
        elif cmd == "dashboard":
            from cjc.dashboard import cmd_dashboard
            cmd_dashboard(args)
        elif cmd == "serve":
            from cjc.live_server import cmd_serve
            cmd_serve(args)
        elif cmd == "ci-init":
            from cjc.ci_generator import cmd_ci_init
            cmd_ci_init(args)
        elif cmd == "plugin":
            from cjc.plugin_manager import cmd_plugin
            cmd_plugin(args)
        elif cmd in ("--help", "-h", "help"):
            print_usage()
        else:
            print(f"未知命令: {cmd}")
            print_usage()
            sys.exit(1)
    except ImportError as e:
        print(f"模块加载失败: {e}")
        print("请确保 scripts/cjc/ 目录完整。")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n⏹  已中断")
        sys.exit(130)


if __name__ == "__main__":
    main()
