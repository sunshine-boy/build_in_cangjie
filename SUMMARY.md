# SUMMARY.md — build_in_cangjie

**自动生成时间**: 2026-07-04 16:52:52

## 项目概览

| 指标 | 数据 |
|------|------|
| 版本 | v1.0 (补丁管线/CI/RAG/Skills/Agent 完整增强) |
| 核心模块 | 21 个 |
| 已收录项目 | 7 个 / 7 个版本 |
| 知识图谱条目 | 273 条 |
| 质量门禁 | G0-G4 |
| 构建步骤 | 10 步管线 + 6 步收尾 |
| 外部依赖 | 零 |

## 模块清单

| 模块 | 文件 | 说明 |
|------|------|------|
| CLI 入口 | `cjc-run.py` | 统一命令行入口 |
| 配置 | `scripts/cjc/config.py` | 全局常量与配置 |
| 工具 | `scripts/cjc/utils.py` | 通用工具函数 |
| 注册 | `scripts/cjc/registry.py` | 项目注册与状态管理 |
| 驱动 | `scripts/cjc/driver.py` | 10 步构建管线引擎 |
| 预扫描 | `scripts/cjc/pre_scan.py` | 构建前风险扫描 |
| 引擎 | `scripts/cjc/engine.py` | 五阶段错误匹配引擎 (Phase 1) |
| 引擎 v2 | `scripts/cjc/engine_v2.py` | 增强版引擎 + RAG 兜底 (Phase 2) |
| 打包 | `scripts/cjc/package_builder.py` | 打包归档 |
| 收尾 | `scripts/cjc/finish.py` | 6 步收尾（含补丁管线） |
| 验证 | `scripts/cjc/verify.py` | G0-G4 质量门禁 |
| 补丁管线 | `scripts/cjc/patch_pipeline.py` | 自动生成/管理/应用补丁 |
| Corpus RAG | `scripts/cjc/corpus_rag.py` | CangjieCorpus 全文检索+engine集成 |
| Skills 管理 | `scripts/cjc/skills_manager.py` | CangjieSkills 技能注入 |
| Agent 执行 | `scripts/cjc/agent_runner.py` | CangjieMagic DSL + 技能注入 |
| 编辑追踪 | `scripts/cjc/edit_tracker.py` | 源码变更追踪 |
| 工作流检查 | `scripts/cjc/workflow_checks.py` | W1-W4 工作流合规 |
| 知识质量 | `scripts/cjc/kb_quality.py` | 知识图谱校验/升级/度量 |
| CI 环境初始化 | `ci/cangjie/setup.sh` | 环境初始化 |
| CI 构建验证 | `ci/cangjie/build_and_test.sh` | 构建与验证 |
| CI 产物上传 | `ci/cangjie/upload.sh` | 产物上传 |

## 知识图谱分类统计

| 类别 | 条目数 |
|------|--------|
| compile | 174 |
| runtime | 28 |
| platform | 21 |
| toolchain | 19 |
| dependency | 16 |
| link | 15 |
| **总计** | **273** |

## 项目构建一览

| 项目 | 版本 | 状态 |
|------|------|------|
| c/cjson4cj | 1.0.0 | 🟢 built |
| h/hello4cj | 0.1.0 | ⬜ registered |
| m/markdown4cj | 1.0.0 | 🟢 built |
| m/mustache4cj | 1.0.0 | 🟢 built |
| n/native-module-cj | 0.1.0 | ⬜ registered |
| p/pinyin4cj | 0.1.0 | ⬜ registered |
| s/string-utils-cj | 0.1.0 | ⬜ registered |

---
*自动生成 by cjc-run.py summary*
