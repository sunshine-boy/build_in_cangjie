# SUMMARY.md — build_in_cangjie

**自动生成时间**: 2026-07-03 20:08

## 项目概览

| 指标 | 数据 |
|------|------|
| 版本 | v11.0 (子Agent协作框架/G5自动化/打回重做闭环) |
| Python 模块 | 33 个 |
| 仓颉原生模块 | 7 个 (.cj) |
| 插件 | 3 个 (validate_manifest/size_report/auto_changelog) |
| 已收录项目 | 8 个 (hello4cj/pinyin4cj/string-utils-cj/native-module-cj/markdown4cj/mustache4cj/markwon4cj) |
| 知识图谱条目 | 274 条 (compile 174 / runtime 30 / platform 21 / toolchain 19 / dependency 16 / link 15) |
| 质量门禁 | G0-G5 (含自动打回重做) |
| 构建步骤 | 11 步管线 + 6 步收尾 + 3 插件步骤 |
| 测试用例 | 174 个 (10 文件, unit 48 + integration 34 + regression 19 + engine 58 + verify 15) |
| CI/CD | 2 workflows (feat→main gate + 4-platform release) |
| 外部依赖 | pytest + pyyaml |

## 模块清单

| 模块 | 文件 | 说明 |
|------|------|------|
| CLI 入口 | `cjc-run.py` | 统一命令行入口 (30 命令) |
| 配置 | `scripts/cjc/config.py` | 全局常量与配置 |
| 工具 | `scripts/cjc/utils.py` | 通用工具 + 结构化日志 |
| 注册 | `scripts/cjc/registry.py` | 项目注册与状态管理 |
| 驱动 | `scripts/cjc/driver.py` | 11 步构建管线 (@step 注册表 + 并行 + 缓存 + 增量) |
| 预扫描 | `scripts/cjc/pre_scan.py` | 构建前风险扫描 |
| 引擎 | `scripts/cjc/engine.py` | 五阶段错误匹配 (Phase 1, 已废弃) |
| 引擎 v2 | `scripts/cjc/engine_v2.py` | 增强版 + RAG 兜底 (Phase 2) |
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
| CI 环境 | `ci/cangjie/setup.sh` | 环境初始化 |
| CI 构建 | `ci/cangjie/build_and_test.sh` | 构建与验证 |
| CI 上传 | `ci/cangjie/upload.sh` | 产物上传 |

## 知识图谱分类统计

| 类别 | 条目数 |
|------|:---:|
| compile | 174 |
| runtime | 30 |
| platform | 21 |
| toolchain | 19 |
| dependency | 16 |
| link | 15 |
| **总计** | **274** |

## 测试金字塔

| 层级 | 文件 | 用例 | 覆盖范围 |
|------|------|:---:|------|
| unit | 6 | 48 | config/utils/driver/package/corpus/knowledge |
| integration | 1 | 34 | 管线smoke/缓存/HANDOFF/并行/插件 |
| regression | 1 | 19 | golden pattern/索引/KV解析/快照 |
| engine | 1 | 58 | tokenize/context/coarse/fine/solutions/principle/output/RAG |
| **总计** | **10** | **159** | |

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
