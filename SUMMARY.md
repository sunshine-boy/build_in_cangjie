# SUMMARY.md — build_in_cangjie

**自动生成时间**: 2026-07-04 12:35

## 项目概览

| 指标 | 数据 |
|------|------|
| 版本 | v12.1 (安全审计 P0-P2 + 单测补齐 P3, +93 用例) |
| Python 模块 | 49 个 (含 agent_task/agent_topology/skill_spec/root_cause/rollback/auto_fix 等新模块) |
| 仓颉原生模块 | 7 个 (.cj) |
| 插件 | 3 个 + 脚手架生成 (validate_manifest/size_report/auto_changelog) |
| 已收录项目 | 6 个 (hello4cj/pinyin4cj/string-utils-cj/native-module-cj/markdown4cj/mustache4cj) |
| 知识图谱条目 | 273 条 (compile 76 / link 57 / platform 61 / dependency 29 / toolchain 19 / runtime 31) |
| 质量门禁 | G0-G5 (含自动打回重做) |
| 构建步骤 | 11 步管线 + 6 步收尾 + 3 插件步骤 |
| 测试用例 | 460 个 (27 文件, 12s) |
| CLI 命令 | 37 个 |
| CI/CD | 2 workflows (feat→main gate + 4-platform release) |
| 外部依赖 | pytest + pyyaml |
| 语料库 | references/cangjie-corpus (manual/libs/ohos/tools) |

## 模块清单

| 模块 | 文件 | 说明 |
|------|------|------|
| CLI 入口 | `cjc-run.py` | 统一命令行入口 (37 命令) |
| 配置 | `scripts/cjc/config.py` | 全局常量与配置 |
| 工具 | `scripts/cjc/utils.py` | 通用工具 + 结构化日志 |
| 注册 | `scripts/cjc/registry.py` | 项目注册与模板脚手架 (D1) |
| 驱动 | `scripts/cjc/driver.py` | 11 步构建管线 (@step 注册表 + cmd_build 主控) |
| 构建缓存 | `scripts/cjc/cache.py` | 步骤级增量 hash + 源码级构建缓存 |
| 增量构建 | `scripts/cjc/incremental_cache.py` | C4: 文件级+符号级增量 (文件hash/依赖图) |
| 远程缓存 | `scripts/cjc/remote_cache.py` | C1: cj-pkgs/HTTP/文件远程缓存 |
| 并行调度 | `scripts/cjc/parallel.py` | ThreadPoolExecutor 并行组 |
| 插件发现 | `scripts/cjc/plugin_loader.py` | plugins/ 目录外部步骤自动发现 |
| 向量召回 | `scripts/cjc/vector_recall.py` | A1: char n-gram TF-IDF 向量召回 |
| 预扫描 | `scripts/cjc/pre_scan.py` | 构建前风险扫描 |
| 引擎 v2 | `scripts/cjc/engine_v2.py` | 五维评分 + RAG 兜底 |
| 打包 | `scripts/cjc/package_builder.py` | 打包 (Strip + SHA256 + SBOM) |
| 收尾 | `scripts/cjc/finish.py` | 6 步收尾（含补丁管线） |
| 验证 | `scripts/cjc/verify.py` | G0-G5 质量门禁 (v2: 含打回重做) |
| 补丁管线 | `scripts/cjc/patch_pipeline.py` | 自动生成/管理/应用/冲突检测 (F5) |
| Corpus RAG | `scripts/cjc/corpus_rag.py` | CangjieCorpus 全文检索 (30 std 模块) |
| Skills 管理 | `scripts/cjc/skills_manager.py` | CangjieSkills 管理 (v2: 动态技能解析) |
| 技能市场 | `scripts/cjc/skill_spec.py` | B2: .skillspec 打包/安装/搜索 |
| Agent 执行 | `scripts/cjc/agent_runner.py` | 子Agent协作框架 (v2: spawn/dispatch/report/collect) |
| Agent 任务 | `scripts/cjc/agent_task.py` | Agent 任务存储 + B4 分区管理 |
| Agent 拓扑 | `scripts/cjc/agent_topology.py` | B1: Agent 拓扑树形视图 |
| Agent 记忆 | `scripts/cjc/agent_memory.py` | B3: 子Agent 经验回写主图谱 |
| 编辑追踪 | `scripts/cjc/edit_tracker.py` | 源码变更追踪 |
| 工作流检查 | `scripts/cjc/workflow_checks.py` | W1-W5 工作流合规 (v2: 含打回协议) |
| 知识质量 | `scripts/cjc/kb_quality.py` | 知识图谱校验/升级/度量 |
| 构建指标 | `scripts/cjc/build_metrics.py` | 构建耗时分析 + 异常检测 + 耗时预测 (C3) + 并行效率 (F3) |
| 仪表盘 | `scripts/cjc/dashboard.py` | HTML 可视化 (含 Gantt/热力图/饼图) |
| 实时服务 | `scripts/cjc/live_server.py` | SSE 实时推送 |
| CI 生成器 | `scripts/cjc/ci_generator.py` | GitHub Actions 模板 |
| 插件管理 | `scripts/cjc/plugin_manager.py` | 插件市场 (D3: list/info/enable/disable/install/search/create) |
| 自动学习 | `scripts/cjc/auto_learn.py` | A2: 编译失败自动收集 draft |
| 自动修复 | `scripts/cjc/auto_fix.py` | F4: AI 生成修复建议 (LLM+规则回退) |
| 根因分类 | `scripts/cjc/root_cause.py` | F2: 构建失败根因分析 |
| 一键回滚 | `scripts/cjc/rollback.py` | F6: 从备份恢复源码+状态 |
| 图谱健康 | `scripts/cjc/kg_health.py` | A3: 覆盖率/衰减率/准确率三类指标 |
| 知识聚类 | `scripts/cjc/kg_cluster.py` | A4: 错误特征向量聚类，跨项目知识迁移 |
| TPC 移植 | `scripts/cjc/port.py` | D2: 自动分析上游模块结构→生成 .cj 框架 |
| 构建溯源 | `scripts/cjc/trace.py` | E4: 产物反查项目/版本/补丁/commit |
| 测试运行 | `scripts/cjc/runner.py` | test/lint/cov 统一运行入口 |
| 依赖解析 | `scripts/cjc/dependency.py` | cjpm 依赖树解析与安装 |
| 批量调度 | `scripts/cjc/dispatch_v2.py` | 多项目并行调度 + 报告生成 (B4) |
| 安装器 | `scripts/cjc/installer.py` | 预编译包安装 (SHA256 校验) |
| 知识管理 | `scripts/cjc/knowledge.py` | 知识图谱 CRUD (graph add/list/validate) |
| 平台检测 | `scripts/cjc/platform.py` | OS/架构/工具链检测 |
| 摘要生成 | `scripts/cjc/summary.py` | 自动生成 SUMMARY.md |
| 拓扑分析 | `scripts/cjc/topology.py` | 项目依赖拓扑分析 |
| AtomCode | `scripts/cjc/atomcode_runner.py` | AtomCode 集成入口 |
| CI 环境 | `ci/cangjie/setup.sh` | 环境初始化 |
| CI 构建 | `ci/cangjie/build_and_test.sh` | 构建与验证 |
| CI 上传 | `ci/cangjie/upload.sh` | 产物上传 |

## 知识图谱分类统计

| 类别 | 条目数 |
|------|:---:|
| compile (C001-C099) | 76 |
| link (C100-C199) | 57 |
| platform (C200-C299) | 61 |
| dependency (C300-C399) | 29 |
| toolchain (C400-C499) | 19 |
| runtime (C500-C599) | 31 |
| **总计** | **273** |

## 测试金字塔

| 层级 | 文件 | 用例 | 覆盖范围 |
|------|------|:---:|------|
| engine | 2 | 89 | engine v1(58) + engine_v2_core(31) |
| integration | 1 | 34 | 管线smoke/缓存/HANDOFF/并行/插件 |
| regression | 1 | 19 | golden pattern/索引/KV解析/快照 |
| unit | 23 | 318 | config(5)/utils(14)/driver(10)/package(6)/corpus(6)/knowledge(7)/agent(15)/verify(18)/patch_pipeline(14)/installer(13)/vector_recall(24)/agent_task(21)/incremental_cache(21)/remote_cache(12)/dispatch_v2(18)/dashboard(23)/corpus_rag(16)/agent_runner(13)/kg_cluster(21)/kg_health(16)/registry(11)/http_utils(9)/safe_extractall(5) |
| **总计** | **27** | **460** | |

## 项目构建一览

| 项目 | 版本 | 状态 |
|------|------|------|
| h/hello4cj | 0.1.0 | 🟢 registered |
| m/mustache4cj | 1.0.0 | 🟢 G0-G5 ✅ |
| m/markdown4cj | 1.0.0 | 🟡 migrated |
| n/native-module-cj | 0.1.0 | 🟢 registered |
| p/pinyin4cj | 0.1.0 | 🟢 registered |
| s/string-utils-cj | 0.1.0 | 🟢 registered |

---

*自动生成 by cjc-run.py summary* · [项目哲学](./KNOW_YOUR_WHY.md) · [Agent契约](./SKILL.md) · [工作流手册](./WORKFLOW.md)
