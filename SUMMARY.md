# SUMMARY.md — build_in_cangjie

**自动生成时间**: 2026-07-05 10:48

## 项目概览

| 指标 | 数据 |
|------|------|
| 版本 | v12.1.0 (补丁管线/CI/RAG/Skills/Agent/安全审计 完整增强) |
| 核心模块 | 67 个 (55 主模块 + 12 steps 子包) |
| 已收录项目 | 8 个 / 8 个版本 |
| 知识图谱条目 | 273 条 |
| 质量门禁 | G0-G5 |
| 构建步骤 | 11 步管线 + 6 步收尾 |
| 测试用例 | 1031 个 (67 文件, 12s) |
| SKILL 铁律 | 15 条 (R1-R15) |
| 支持平台 | 4 个 (macOS/Linux/Windows/HarmonyOS) |
| 外部依赖 | pyyaml (运行) + pytest (dev) |

## 模块清单

> 完整模块清单见 README.md「工程架构」。本表仅列核心模块，按功能分组。

### 核心引擎 (55 主模块)

| 模块 | 文件 | 说明 |
|------|------|------|
| CLI 入口 | `cjc-run.py` | 统一命令行入口 (40 个命令) |
| 配置 | `scripts/cjc/config.py` | 全局常量与配置 |
| 工具 | `scripts/cjc/utils.py` | 通用工具函数 (run_cmd / _safe_extractall / log_json) |
| 注册 | `scripts/cjc/registry.py` | 项目注册与状态管理 |
| 驱动 | `scripts/cjc/driver.py` | 11 步构建管线引擎 (注册表模式) |
| 步骤子包 | `scripts/cjc/steps/` | 11 个步骤处理器 (step1-step10 + step25) |
| 预扫描 | `scripts/cjc/pre_scan.py` | 构建前风险扫描 (8 条规则) |
| 引擎 v2 | `scripts/cjc/engine_v2.py` | 五维评分错误引擎 + RAG 兜底 |
| KG 索引 | `scripts/cjc/kg_index.py` | 知识图谱索引加载 (叶模块，消除循环导入) |
| 打包 | `scripts/cjc/package_builder.py` | 打包归档 (Strip + SHA256 + SBOM) |
| 收尾 | `scripts/cjc/finish.py` | 6 步收尾（含补丁管线） |
| 验证 | `scripts/cjc/verify.py` | G0-G5 质量门禁 (含自动打回重做) |
| 补丁管线 | `scripts/cjc/patch_pipeline.py` | 自动生成/管理/应用补丁 + 冲突检测 |
| Corpus RAG | `scripts/cjc/corpus_rag.py` | CangjieCorpus 全文检索+engine集成 |
| LLM 服务 | `scripts/cjc/llm_service.py` | LLM 调用独立模块 (P2-9 分离) |
| AI 修复 | `scripts/cjc/auto_fix.py` | AI 自动修复建议 (HTTPS 强制) |
| 根因分析 | `scripts/cjc/root_cause.py` | 构建失败根因分类 (F2) |
| 一键回滚 | `scripts/cjc/rollback.py` | 备份恢复 + 状态重置 (F6) |
| 平台检测 | `scripts/cjc/platform.py` | 四平台自动检测 + 交叉编译 |
| 并行调度 | `scripts/cjc/dispatch_v2.py` | ThreadPoolExecutor + 远程分发 (C2) |
| 拓扑排序 | `scripts/cjc/topology.py` | Kahn 算法依赖拓扑 |
| 缓存 | `scripts/cjc/cache.py` | 步骤级增量 hash + 源码级构建缓存 |
| 增量缓存 | `scripts/cjc/incremental_cache.py` | 文件级+符号级增量 (C4) |
| 远程缓存 | `scripts/cjc/remote_cache.py` | 远程构建缓存 (C1) |
| Agent 框架 | `scripts/cjc/agent_runner.py` | 子Agent协作 v2 + 委派 + 质量汇总 |
| Agent 上下文 | `scripts/cjc/agent_spawn.py` | 子Agent上下文生成 (拆分新模块) |
| Agent 汇总 | `scripts/cjc/agent_collect.py` | 子Agent结果汇总 (拆分新模块) |
| 远程执行 | `scripts/cjc/dispatch_executor.py` | 单项目远程执行 (拆分新模块) |
| 远程报告 | `scripts/cjc/dispatch_report.py` | 远程构建报告 (拆分新模块) |
| 编辑追踪 | `scripts/cjc/edit_tracker.py` | 源码变更追踪 |
| 工作流检查 | `scripts/cjc/workflow_checks.py` | W1-W5 工作流合规 |
| 知识质量 | `scripts/cjc/kb_quality.py` | 知识图谱校验/升级/度量 |
| KG 健康 | `scripts/cjc/kg_health.py` | KG 健康度量 (A3) |
| KG 聚类 | `scripts/cjc/kg_cluster.py` | 知识聚类 + 跨项目迁移 (A4) |
| 构建指标 | `scripts/cjc/build_metrics.py` | 耗时分析 + 预测 (C3) + 并行效率 (F3) |
| 仪表盘 | `scripts/cjc/dashboard.py` | HTML 可视化 (Gantt+热力图+饼图) |
| 实时推送 | `scripts/cjc/live_server.py` | SSE 实时监控 |
| 移植 | `scripts/cjc/port.py` | TPC 移植自动化 (D2) |
| 溯源 | `scripts/cjc/trace.py` | 构建溯源 (E4) |
| 自动学习 | `scripts/cjc/auto_learn.py` | 自动学习闭环 (A2) |
| Skills 管理 | `scripts/cjc/skills_manager.py` | CangjieSkills 技能注入 |
| 技能规格 | `scripts/cjc/skill_spec.py` | 技能市场 .skillspec (B2) |
| 插件加载 | `scripts/cjc/plugin_loader.py` | plugins/ 外部步骤自动发现 |
| 插件市场 | `scripts/cjc/plugin_manager.py` | 插件市场管理 (D3) |
| CI 生成 | `scripts/cjc/ci_generator.py` | GitHub Actions 模板 |
| AtomCode | `scripts/cjc/atomcode_runner.py` | AtomCode Skill 上下文 |
| 安装器 | `scripts/cjc/installer.py` | 自托管注册中心 (本地 + AtomGit Releases) |
| 依赖 | `scripts/cjc/dependency.py` | cjpm.toml 依赖解析 |
| 回滚 | `scripts/cjc/rollback.py` | 一键回滚 (F6) |
| 知识读写 | `scripts/cjc/knowledge.py` | 知识图谱读写 |
| 公共工具 | `scripts/cjc/utils.py` | log_json / run_cmd / _safe_extractall |
| 向量召回 | `scripts/cjc/vector_recall.py` | char n-gram TF-IDF (A1) |
| 摘要 | `scripts/cjc/summary.py` | 报告汇总 |
| Agent 任务 | `scripts/cjc/agent_task.py` | Agent 任务存储 + 分区管理 |
| Agent 记忆 | `scripts/cjc/agent_memory.py` | Agent 记忆持久化 (B3) |
| Agent 拓扑 | `scripts/cjc/agent_topology.py` | Agent 拓扑视图 (B1) |
| 包构建器 | `scripts/cjc/package_builder.py` | 打包流水线 |

### 步骤处理器 (12 子模块)

| 模块 | 文件 | 说明 |
|------|------|------|
| 步骤注册 | `scripts/cjc/steps/__init__.py` | 导入全部 11 步触发注册 |
| Step 1 | `steps/step1_register.py` | 项目注册 + 源码获取 + 补丁 |
| Step 2 | `steps/step2_deps.py` | 依赖解析 |
| Step 2.5 | `steps/step25_prescan.py` | 预扫描 |
| Step 3 | `steps/step3_env.py` | 环境配置 |
| Step 4 | `steps/step4_build.py` | cjpm build |
| Step 5 | `steps/step5_test.py` | cjpm test |
| Step 6 | `steps/step6_lint.py` | cjfmt + cjlint |
| Step 7 | `steps/step7_cov.py` | cjcov |
| Step 8 | `steps/step8_package.py` | 打包 |
| Step 9 | `steps/step9_verify.py` | 部署验证 |
| Step 10 | `steps/step10_finish.py` | 收尾 |

## 知识图谱分类统计

> 按 `knowledge/graph/C*.kv` 实际文件统计 (2026-07-05)。

| 类别 | 代码范围 | 条目数 |
|------|----------|:---:|
| 编译错误 | C001-C099 | 76 |
| 链接错误 | C100-C199 | 57 |
| 平台错误 | C200-C299 | 61 |
| 依赖错误 | C300-C399 | 29 |
| 工具链错误 | C400-C499 | 19 |
| 运行时错误 | C500-C599 | 31 |
| **总计** | — | **273** |

## 项目构建一览

| 项目 | 版本 | 状态 |
|------|------|------|
| c/cjson4cj | 1.0.0 | 🟢 built |
| h/hello4cj | 0.1.0 | ⬜ registered |
| h/httpclient4cj | 1.0.0 | 🟢 built |
| m/markdown4cj | 1.0.0 | 🟢 built |
| m/mustache4cj | 1.0.0 | 🟢 built |
| n/native-module-cj | 0.1.0 | ⬜ registered |
| p/pinyin4cj | 0.1.0 | ⬜ registered |
| s/string-utils-cj | 0.1.0 | ⬜ registered |

---
*自动生成 by cjc-run.py summary* · 与 `pyproject.toml` (v12.1.0) + `knowledge/graph/index.tsv` (273) + `pytest tests/` (1031) 同步
