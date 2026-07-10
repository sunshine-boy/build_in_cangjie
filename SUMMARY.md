# SUMMARY.md — build_in_cangjie

**自动生成时间**: 2026-07-10 05:53:45

## 项目概览

| 指标 | 数据 |
|------|------|
| 版本 | **v12.2.0** |
| 核心模块 | 107 个 |
| 已收录项目 | 6 个 / 6 个版本 |
| 知识图谱条目 | 287 条 |
| 质量门禁 | G0-G6（含自动打回重做） |
| 构建步骤 | 11 步管线 + 6 步收尾 |
| 外部依赖 | 零（仅 pytest + pyyaml） |

## 模块清单

| 模块 | 文件 | 说明 |
|------|------|------|
| CLI 入口 | `cjc-run.py` | 统一命令行入口 |
| Agent Collect | `scripts/cjc/agent_collect.py` |  |
| Agent 记忆 | `scripts/cjc/agent_memory.py` | Agent 记忆持久化 (B3) |
| Agent Memory Cli | `scripts/cjc/agent_memory_cli.py` |  |
| Agent Memory Core | `scripts/cjc/agent_memory_core.py` |  |
| Agent 执行 | `scripts/cjc/agent_runner.py` | CangjieMagic DSL + 技能注入 |
| Agent Runner Cli | `scripts/cjc/agent_runner_cli.py` |  |
| Agent Runner Core | `scripts/cjc/agent_runner_core.py` |  |
| Agent Spawn | `scripts/cjc/agent_spawn.py` |  |
| Agent 任务 | `scripts/cjc/agent_task.py` | Agent 任务存储 + 分区管理 |
| Agent 拓扑 | `scripts/cjc/agent_topology.py` | Agent 拓扑视图 (B1) |
| Archives Cleanup | `scripts/cjc/archives_cleanup.py` |  |
| AtomCode | `scripts/cjc/atomcode_runner.py` | AtomCode Skill 上下文 |
| Atomgit Api | `scripts/cjc/atomgit_api.py` |  |
| 自动修复 | `scripts/cjc/auto_fix.py` | AI 自动修复 (F4) |
| 自动学习 | `scripts/cjc/auto_learn.py` | 自动学习闭环 (A2) |
| Auto Learn Cli | `scripts/cjc/auto_learn_cli.py` |  |
| Auto Learn Core | `scripts/cjc/auto_learn_core.py` |  |
| 构建指标 | `scripts/cjc/build_metrics.py` | 构建耗时分析 + 耗时预测 + 并行效率 |
| Build Metrics Cli | `scripts/cjc/build_metrics_cli.py` |  |
| Build Metrics Core | `scripts/cjc/build_metrics_core.py` |  |
| Build State | `scripts/cjc/build_state.py` |  |
| 缓存 | `scripts/cjc/cache.py` | 步骤级增量 hash + 源码级构建缓存 |
| Changelog Gen | `scripts/cjc/changelog_gen.py` |  |
| CI 生成 | `scripts/cjc/ci_generator.py` | GitHub Actions 模板生成 |
| Cj Pkgs Cli | `scripts/cjc/cj_pkgs_cli.py` |  |
| 命令执行 | `scripts/cjc/cmd.py` | subprocess 安全执行 + 工具检测 |
| 配置 | `scripts/cjc/config.py` | 全局常量与 BUILD_STEPS |
| Corpus RAG | `scripts/cjc/corpus_rag.py` | CangjieCorpus 全文检索+engine集成 |
| Corpus Rag Cli | `scripts/cjc/corpus_rag_cli.py` |  |
| Corpus Rag Core | `scripts/cjc/corpus_rag_core.py` |  |
| 仪表盘 | `scripts/cjc/dashboard.py` | HTML 可视化 Gantt 图/热力图 |
| Dashboard Data | `scripts/cjc/dashboard_data.py` |  |
| Dashboard Render | `scripts/cjc/dashboard_render.py` |  |
| 任务拆解 | `scripts/cjc/decomposer.py` | D3 适配任务→8-11 子任务 |
| 依赖解析 | `scripts/cjc/dependency.py` | cjpm.toml 依赖解析 |
| Dispatch Executor | `scripts/cjc/dispatch_executor.py` |  |
| Dispatch Report | `scripts/cjc/dispatch_report.py` |  |
| 批量调度 | `scripts/cjc/dispatch_v2.py` | 并行批量调度 + 远程分发 |
| Dispatch V2 Cli | `scripts/cjc/dispatch_v2_cli.py` |  |
| Dispatch V2 Core | `scripts/cjc/dispatch_v2_core.py` |  |
| Docgen | `scripts/cjc/docgen.py` |  |
| 驱动 | `scripts/cjc/driver.py` | 11 步构建管线引擎 |
| 编辑追踪 | `scripts/cjc/edit_tracker.py` | 源码变更追踪（快照→对比→manifest） |
| Engine Core | `scripts/cjc/engine_core.py` |  |
| Engine Core Pipeline | `scripts/cjc/engine_core_pipeline.py` |  |
| Engine Core Stages | `scripts/cjc/engine_core_stages.py` |  |
| 引擎 v2 | `scripts/cjc/engine_v2.py` | 增强版引擎 + RAG 兜底 (Phase 2) |
| Event Bus | `scripts/cjc/event_bus.py` |  |
| 收尾 | `scripts/cjc/finish.py` | 6 步收尾（补丁+归档+G0-G6+知识缺口+摘要+定稿） |
| Harmonyos Adapter | `scripts/cjc/harmonyos_adapter.py` |  |
| HTTP 工具 | `scripts/cjc/http.py` | HTTP GET/PUT/HEAD + 超时重试 |
| 增量缓存 | `scripts/cjc/incremental_cache.py` | 文件级+符号级增量 (C4) |
| 安装 | `scripts/cjc/installer.py` | 自托管注册中心 + install 命令 |
| IO 工具 | `scripts/cjc/io_helpers.py` | 文件读写/原子追加/构建上下文 |
| 知识质量 | `scripts/cjc/kb_quality.py` | 知识图谱校验/升级/度量 |
| 知识聚类 | `scripts/cjc/kg_cluster.py` | 跨项目知识迁移 (A4) |
| Kg Cluster Cli | `scripts/cjc/kg_cluster_cli.py` |  |
| Kg Cluster Core | `scripts/cjc/kg_cluster_core.py` |  |
| KG 健康 | `scripts/cjc/kg_health.py` | KG 健康度量（覆盖率/衰减率/准确率） |
| Kg Health Cli | `scripts/cjc/kg_health_cli.py` |  |
| Kg Health Core | `scripts/cjc/kg_health_core.py` |  |
| Kg Index | `scripts/cjc/kg_index.py` |  |
| Kg Sync | `scripts/cjc/kg_sync.py` |  |
| 知识 | `scripts/cjc/knowledge.py` | 知识图谱读写 |
| 实时服务 | `scripts/cjc/live_server.py` | SSE 实时推送 |
| Live Server Service | `scripts/cjc/live_server_service.py` |  |
| Llm Service | `scripts/cjc/llm_service.py` |  |
| 打包 | `scripts/cjc/package_builder.py` | Strip + SHA256 + CycloneDX SBOM |
| 并行 | `scripts/cjc/parallel.py` | ThreadPoolExecutor 并行组 |
| 补丁管线 | `scripts/cjc/patch_pipeline.py` | 自动生成/管理/应用补丁 |
| Patch Pipeline Cli | `scripts/cjc/patch_pipeline_cli.py` |  |
| Patch Pipeline Core | `scripts/cjc/patch_pipeline_core.py` |  |
| 平台检测 | `scripts/cjc/platform.py` | 四平台自动检测 + 交叉编译 |
| 插件加载 | `scripts/cjc/plugin_loader.py` | plugins/ 外部步骤自动发现 |
| 插件管理 | `scripts/cjc/plugin_manager.py` | 插件市场管理 (D3) |
| Plugin Manager Cli | `scripts/cjc/plugin_manager_cli.py` |  |
| Plugin Manager Core | `scripts/cjc/plugin_manager_core.py` |  |
| 移植 | `scripts/cjc/port.py` | TPC 移植自动化 (D2) |
| Port Analysis | `scripts/cjc/port_analysis.py` |  |
| Port Cli | `scripts/cjc/port_cli.py` |  |
| Port Codegen | `scripts/cjc/port_codegen.py` |  |
| Port Skeleton | `scripts/cjc/port_skeleton.py` |  |
| 预扫描 | `scripts/cjc/pre_scan.py` | 构建前风险扫描（8 条规则） |
| 注册 | `scripts/cjc/registry.py` | 项目注册与状态管理 |
| 远程缓存 | `scripts/cjc/remote_cache.py` | 远程构建缓存 (C1) |
| 回滚 | `scripts/cjc/rollback.py` | 一键回滚 (F6) |
| 根因分析 | `scripts/cjc/root_cause.py` | 构建失败根因分类 (F2) |
| 执行器 | `scripts/cjc/runner.py` | 构建执行器 |
| Sbom Collector | `scripts/cjc/sbom_collector.py` |  |
| 安全工具 | `scripts/cjc/security.py` | SHA256 / 安全解压 tar |
| 技能市场 | `scripts/cjc/skill_spec.py` | 技能市场 .skillspec (B2) |
| Skills 管理 | `scripts/cjc/skills_manager.py` | CangjieSkills 技能注入 |
| Skills Store | `scripts/cjc/skills_store.py` |  |
| 总结 | `scripts/cjc/summary.py` | SUMMARY.md 自动生成 |
| 拓扑排序 | `scripts/cjc/topology.py` | Kahn 拓扑排序 |
| 溯源 | `scripts/cjc/trace.py` | 构建溯源 (E4) |
| 工具 | `scripts/cjc/utils.py` | 通用工具函数（日志/输出/HANDOFF） |
| 向量召回 | `scripts/cjc/vector_recall.py` | char n-gram TF-IDF 向量召回 |
| 验证 | `scripts/cjc/verify.py` | G0-G6 质量门禁 + 自动打回重做 |
| Verify Cli | `scripts/cjc/verify_cli.py` |  |
| Verify Core | `scripts/cjc/verify_core.py` |  |
| Version Mgr | `scripts/cjc/version_mgr.py` |  |
| 工作流检查 | `scripts/cjc/workflow_checks.py` | W1-W5 工作流合规 |
| CI 环境初始化 | `ci/cangjie/setup.sh` | 环境初始化 |
| CI 构建验证 | `ci/cangjie/build_and_test.sh` | 构建与验证 |
| CI 产物上传 | `ci/cangjie/upload.sh` | 产物上传 |

## 知识图谱分类统计

| 类别 | 条目数 |
|------|--------|
| compile | 188 |
| runtime | 28 |
| platform | 21 |
| toolchain | 19 |
| dependency | 16 |
| link | 15 |
| **总计** | **287** |

## 项目构建一览

| 项目 | 版本 | 状态 |
|------|------|------|
| c/cjson4cj | 1.0.0 | 🟢 built |
| c/colorama4cj | 1.0.0 | 🟢 built |
| d/dashu4cj | 0.4.4 | ⬜ registered |
| h/httpclient4cj | 1.0.0 | ⬜ registered |
| m/markdown4cj | 1.0.0 | 🟢 built |
| m/mustache4cj | 1.0.0 | 🟢 built |

---
*自动生成 by cjc-run.py summary*
