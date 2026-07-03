# SUMMARY.md — build_in_cangjie

**自动生成时间**: 2026-07-03 20:08

## 项目概览

| 指标 | 数据 |
|------|------|
| 版本 | v11.0 (子Agent协作框架/G5自动化/打回重做闭环) |
| Python 模块 | 41 个 (含 auto_learn/kg_cluster/kg_health/port/trace/agent_memory 等扩展模块) |
| 仓颉原生模块 | 7 个 (.cj) |
| 插件 | 3 个 (validate_manifest/size_report/auto_changelog) |
| 已收录项目 | 6 个 (hello4cj/pinyin4cj/string-utils-cj/native-module-cj/markdown4cj/mustache4cj) |
| 知识图谱条目 | 273 条 (compile 76 / link 57 / platform 61 / dependency 29 / toolchain 19 / runtime 31) |
| 质量门禁 | G0-G5 (含自动打回重做) |
| 构建步骤 | 11 步管线 + 6 步收尾 + 3 插件步骤 |
| 测试用例 | 174 个 (10 文件, unit 63 + integration 34 + regression 19 + engine 58) |
| CI/CD | 2 workflows (feat→main gate + 4-platform release) |
| 外部依赖 | pytest + pyyaml |

## 模块清单

| 模块 | 文件 | 说明 |
|------|------|------|
| CLI 入口 | `cjc-run.py` | 统一命令行入口 (30 命令) |
| 配置 | `scripts/cjc/config.py` | 全局常量与配置 |
| 工具 | `scripts/cjc/utils.py` | 通用工具 + 结构化日志 |
| 注册 | `scripts/cjc/registry.py` | 项目注册与状态管理 |
| 驱动 | `scripts/cjc/driver.py` | 11 步构建管线 (@step 注册表 + cmd_build 主控) |
| 构建缓存 | `scripts/cjc/cache.py` | 步骤级增量 hash + 源码级构建缓存 |
| 并行调度 | `scripts/cjc/parallel.py` | ThreadPoolExecutor 并行组 (依赖注入 _execute_step) |
| 插件发现 | `scripts/cjc/plugin_loader.py` | plugins/ 目录外部步骤自动发现 (依赖注入 _STEP_HANDLERS) |
| 向量召回 | `scripts/cjc/vector_recall.py` | A1: char n-gram TF-IDF 向量召回 (拼写错误容错+语义近似) |
| 预扫描 | `scripts/cjc/pre_scan.py` | 构建前风险扫描 |
| 引擎 v2 | `scripts/cjc/engine_v2.py` | 五维评分 + RAG 兜底 (含 _load_index 索引加载) |
| 打包 | `scripts/cjc/package_builder.py` | 打包 (Strip + SHA256) |
| 收尾 | `scripts/cjc/finish.py` | 6 步收尾（含补丁管线） |
| 验证 | `scripts/cjc/verify.py` | G0-G5 质量门禁 (v2: 含打回重做) |
| 补丁管线 | `scripts/cjc/patch_pipeline.py` | 自动生成/管理/应用补丁 |
| Corpus RAG | `scripts/cjc/corpus_rag.py` | CangjieCorpus 全文检索 (30 std 模块) |
| Skills 管理 | `scripts/cjc/skills_manager.py` | CangjieSkills 管理 (v2: 动态技能解析) |
| Agent 执行 | `scripts/cjc/agent_runner.py` | 子Agent协作框架 (v2: spawn/dispatch/report/collect) |
| 编辑追踪 | `scripts/cjc/edit_tracker.py` | 源码变更追踪 |
| 工作流检查 | `scripts/cjc/workflow_checks.py` | W1-W5 工作流合规 (v2: 含打回协议) |
| 知识质量 | `scripts/cjc/kb_quality.py` | 知识图谱校验/升级/度量 |
| 构建指标 | `scripts/cjc/build_metrics.py` | 构建耗时分析 + 异常检测 |
| 仪表盘 | `scripts/cjc/dashboard.py` | HTML 可视化 |
| 实时服务 | `scripts/cjc/live_server.py` | SSE 实时推送 |
| CI 生成器 | `scripts/cjc/ci_generator.py` | GitHub Actions 模板 |
| 插件管理 | `scripts/cjc/plugin_manager.py` | 插件 list/info/enable/disable |
| 自动学习 | `scripts/cjc/auto_learn.py` | A2: 编译失败自动收集 draft，构建成功后入图谱 |
| 图谱健康 | `scripts/cjc/kg_health.py` | A3: 覆盖率/衰减率/准确率三类指标 |
| 知识聚类 | `scripts/cjc/kg_cluster.py` | A4: 错误特征向量聚类，跨项目知识迁移 |
| Agent 记忆 | `scripts/cjc/agent_memory.py` | B3: 子Agent 经验回写主图谱 |
| TPC 移植 | `scripts/cjc/port.py` | D2: 自动分析上游模块结构→生成 .cj 框架 |
| 构建溯源 | `scripts/cjc/trace.py` | E4: 产物反查项目/版本/补丁/commit |
| 测试运行 | `scripts/cjc/runner.py` | test/lint/cov 统一运行入口 |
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
| unit | 11 | 132 | config(5)/utils(14)/driver(10)/package(6)/corpus(6)/knowledge(7)/agent(15)/verify(16)/patch_pipeline(15)/installer(14)/vector_recall(24) |
| integration | 1 | 34 | 管线smoke/缓存/HANDOFF/并行/插件 |
| regression | 1 | 19 | golden pattern/索引/KV解析/快照 |
| engine | 1 | 58 | tokenize/context/coarse/fine/solutions/principle/output/RAG |
| **总计** | **14** | **243** | |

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

*自动生成 by cjc-run.py summary*
