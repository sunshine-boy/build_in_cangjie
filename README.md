# build_in_cangjie — 仓颉编译智能工作站

> **C**ang**J**ie **P**C Build Ecosystem
>
> AI 驱动的仓颉语言自动化编译与移植框架

[![License](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)
[![Cangjie](https://img.shields.io/badge/cangjie-1.0.5_LTS+-orange)](https://developer.huawei.com/consumer/cn/cangjie/)
[![Python](https://img.shields.io/badge/python-3.9+-blue)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Win%20%7C%20HarmonyOS-green)]()
[![Tests](https://img.shields.io/badge/tests-1226_passed-success)]()

---

## 目录

1. [项目简介](#项目简介)
2. [核心能力](#核心能力)
3. [快速开始](#快速开始)
4. [工程架构](#工程架构)
5. [知识图谱](#知识图谱)
6. [CLI 命令参考](#cli-命令参考)
7. [构建管线](#构建管线)
8. [多平台支持](#多平台支持)
9. [AI Agent 集成](#ai-agent-集成)
10. [双仓库协作](#双仓库协作)
11. [可观测性](#可观测性)
12. [项目规模](#项目规模)
13. [贡献指南](#贡献指南)

---

## 项目简介

**build_in_cangjie** 是面向仓颉（Cangjie）语言的 AI 智能化编译与移植框架。它借鉴了 [build_in_harmonyos](https://atomgit.com/OpenHarmonyPCDeveloper/build_in_harmonyos) 的成熟设计理念——"编一次、记一次、下次更快"——并在仓颉生态中实现了 **12 个版本迭代，累计 70+ 项增强**。

### 解决的问题

| 痛点 | 解决方案 |
|------|----------|
| 仓颉编译错误排障靠口口相传 | 287 条知识图谱 + 五维评分 + RAG 兜底 |
| 跨平台构建配置繁琐 | `platform.py` 四平台自动检测 + 预扫描 |
| 批量构建无从下手 | `dispatch_v2.py` ThreadPoolExecutor 并行调度 |
| AI Agent 缺乏仓颉上下文 | `agent_runner.py` + AtomCode + Magic-CLI + ACEHarness 三端集成 |
| 构建经验无法沉淀 | 补丁管线 + 增量构建 + HANDOFF 断点恢复 |
| 重复构建耗时 | 构建缓存 + 步骤级并行 + 增量跳过 |
| 打包产物不可追溯 | Strip 瘦身 + SHA256 签名 + 自托管注册中心 |

### 设计公式

```
AI (逻辑推理) + 结构化约束 (SKILL/铁律) + 经验闭环 (知识图谱) + 工程度量 (监控/测试) = 会成长的自动化平台
```

---

## 核心能力

```
┌──────────────────────────────────────────────────────────────────┐
│                    build_in_cangjie v12.1.0                       │
├──────────────────────────────────────────────────────────────────┤
│  CLI     │ 40 个命令: build/engine/agent/root-cause/rollback…    │
│  构建    │ 11 步管线: 注册→补丁→预扫描→编译→测试→Lint→覆盖率    │
│  知识库  │ 287 条错误模式 (compile/link/platform/dep/toolchain/rt)│
│  智能    │ engine_v2: TF-IDF + Jaccard 五维评分 + CorpusRAG 兜底  │
│  平台    │ macOS / Linux / Windows / HarmonyOS 四平台             │
│  Agent   │ 子Agent协作 v2: 主→子委派 + SKILL注入(15条铁律) + 质量汇总│
│  批量    │ dispatch/agent dispatch: 并行编译 + 远程分发           │
│  质量    │ G0-G6 七道门禁 + 自动打回重做 (--rework=N)            │
│  补丁    │ 生成→验证→冲突检测→自动应用→回滚                       │
│  缓存    │ 本地 SHA256 + 远程缓存 (cj-pkgs/HTTP/文件)             │
│  增量    │ 步骤级 hash → 文件级 hash → 符号级依赖图               │
│  打包    │ Strip 瘦身 + SHA256 签名 + CycloneDX SBOM              │
│  分发    │ cj-pkgs 自托管注册中心 + install 命令                   │
│  诊断    │ root-cause 根因分析 + auto-fix AI 修复建议              │
│  插件    │ @step/@verify/@package 钩子 + plugins/ 动态发现         │
│  可观测  │ JSON Lines 日志 + 构建耗时分析 + HTML 仪表盘 + Gantt   │
│  测试    │ pytest: 1226 用例 / 89 文件 / 13s                        │
│  CI/CD   │ setup.sh + build_and_test.sh + upload.sh               │
└──────────────────────────────────────────────────────────────────┘
```

---

## 快速开始

### 前提条件

| 组件 | 版本 | 说明 |
|------|------|------|
| 仓颉 SDK | **1.0.5 LTS+** | `cjpm` / `cjc` 工具链 |
| Python | 3.9+ | 框架运行环境 + pytest (推荐 3.12+ 启用 tarfile data filter) |
| Git | 2.x | 版本控制 |
| AtomCode | latest | AI 编码助手 (可选) |

### 一键安装 (推荐)

```bash
# 远程下载 + 执行 13 步安装向导 (自动检测工具链 / Git / SSH / AtomCode / Python / Skill 注册)
wget https://atomgit.com/CodexBai/build_in_cangjie/releases/download/%E7%8E%AF%E5%A2%83%E9%85%8D%E7%BD%AE%E5%90%91%E5%AF%BC/setup_wizard.sh && chmod 777 ./setup_wizard.sh && ./setup_wizard.sh
```

或本地执行：

```bash
git clone git@atomgit.com:CodexBai/build_in_cangjie.git
cd build_in_cangjie
sh scripts/setup_wizard.sh
```

### 手动安装

```bash
git clone git@atomgit.com:CodexBai/build_in_cangjie.git
cd build_in_cangjie

# 安装依赖
pip3 install pyyaml pytest

# 运行测试
pytest tests/ -v

# 验证
python3 cjc-run.py --help
```

### 首次构建

```bash
# 1. 注册项目
python3 cjc-run.py init my-project 0.1.0

# 2. 构建 (自动: 补丁→预扫描→编译→测试→Lint→覆盖率→打包→验证)
python3 cjc-run.py build my-project 0.1.0

# 3. 诊断编译错误
python3 cjc-run.py engine "unresolved reference to std.collection"

# 4. 查看构建指标
python3 cjc-run.py metrics

# 5. 从 cj-pkgs 安装预编译包
python3 cjc-run.py install hello4cj
```

---

## 工程架构

```
build_in_cangjie/
│
├── cjc-run.py                 # ★ CLI 统一入口 (40 个命令)
│
├── scripts/
│   ├── setup_wizard.sh        # 13 步环境配置向导 (AtomCode 版)
│   ├── setup_atomcode.sh      # 8 步 Skill 安装子脚本
│   ├── setup_atomcode.ps1     # Windows PowerShell 版
│   │
│   └── cjc/                   # 核心引擎 (67 个 Python 模块: 55 主模块 + 12 steps 子包)
│       ├── driver.py          # 11 步构建管线 (注册表模式 + 并行 + 缓存 + 增量)
│       ├── engine_v2.py       # 错误引擎 v2 (五维评分 + CorpusRAG 兜底)
│       ├── pre_scan.py        # 预扫描 (8 条规则)
│       ├── verify.py          # G0-G6 质量门禁
│       ├── platform.py        # 四平台检测 + 交叉编译
│       ├── dispatch_v2.py     # 并行批量调度 + 远程分发 (C2)
│       ├── topology.py        # Kahn 拓扑排序
│       ├── registry.py        # 项目注册管理 + 模板脚手架 (D1)
│       ├── dependency.py      # cjpm.toml 依赖解析
│       ├── package_builder.py # 打包流水线 (Strip + SHA256 + SBOM)
│       ├── installer.py       # 自托管注册中心 (本地 + AtomGit Releases)
│       ├── patch_pipeline.py  # 补丁管道 + 冲突检测 (F5)
│       ├── corpus_rag.py      # CangjieCorpus RAG (30 std 模块 + 三级权重)
│       ├── agent_runner.py    # Agent 框架 (v2 子Agent委派)
│       ├── agent_task.py      # Agent 任务存储 + 分区管理
│       ├── agent_topology.py  # Agent 拓扑视图 (B1)
│       ├── agent_memory.py    # Agent 记忆持久化 (B3)
│       ├── decomposer.py      # D3 任务拆解: 适配任务 → 8-11 子任务
│       ├── atomcode_runner.py # AtomCode Skill 上下文
│       ├── skills_manager.py  # CangjieSkills 管理
│       ├── skill_spec.py      # 技能市场 .skillspec (B2)
│       ├── auto_learn.py      # 自动学习闭环 (A2)
│       ├── auto_fix.py        # AI 自动修复 (F4)
│       ├── root_cause.py      # 构建失败根因分类 (F2)
│       ├── rollback.py        # 一键回滚 (F6)
│       ├── cache.py           # 步骤级增量 hash + 源码级构建缓存
│       ├── incremental_cache.py # 文件级+符号级增量 (C4)
│       ├── remote_cache.py    # 远程构建缓存 (C1)
│       ├── parallel.py        # ThreadPoolExecutor 并行组
│       ├── plugin_loader.py   # plugins/ 外部步骤自动发现
│       ├── kb_quality.py      # 知识图谱质量检查 + 健康度量 (A3)
│       ├── kg_health.py       # KG 健康度量 (覆盖率/衰减率/准确率)
│       ├── kg_cluster.py      # 知识聚类 + 跨项目迁移 (A4)
│       ├── edit_tracker.py    # 源码变更追踪 (快照→对比→manifest)
│       ├── workflow_checks.py # W1-W5 工作流合规
│       ├── finish.py          # 构建收尾 (6步: 补丁+归档+G0-G6+知识缺口+摘要+定稿)
│       ├── summary.py         # 报告汇总
│       ├── build_metrics.py   # 构建耗时分析 + 耗时预测 (C3) + 并行效率 (F3)
│       ├── dashboard.py       # HTML 可视化仪表盘 (Gantt图+热力图+饼图)
│       ├── live_server.py     # SSE 实时推送
│       ├── port.py            # TPC 移植自动化 (D2)
│       ├── trace.py           # 构建溯源 (E4)
│       ├── runner.py          # 构建执行器
│       ├── config.py          # 全局配置 + BUILD_STEPS
│       ├── knowledge.py       # 知识图谱读写
│       ├── utils.py           # 公共工具 (结构化日志 log_json)
│       ├── vector_recall.py   # A1: char n-gram TF-IDF 向量召回
│       ├── ci_generator.py    # GitHub Actions 模板
│       └── plugin_manager.py  # 插件市场管理 (D3)
│
├── plugins/                   # ★ 插件系统
│   └── __init__.py            # @step 装饰器模板 + 自动发现
│
├── tests/                     # ★ 测试套件 (89 文件 / 1226 用例)
│   ├── conftest.py            # 共享夹具
│   ├── test_config.py         # 配置
│   ├── test_utils.py          # 工具
│   ├── test_driver.py         # 管线
│   ├── test_package.py        # 打包
│   ├── test_corpus.py         # RAG
│   ├── test_knowledge.py      # 图谱
│   ├── test_engine_v2.py      # 错误引擎 v2
│   ├── test_kg_cluster.py     # 知识聚类 (A4)
│   ├── test_registry.py       # 项目注册 (D1)
│   ├── test_kg_health.py      # KG 健康度量 (A3)
│   ├── test_dispatch_v2.py    # 并行调度
│   ├── test_dashboard.py      # 仪表盘
│   ├── test_corpus_rag.py     # Corpus RAG
│   ├── test_agent_runner.py   # Agent 框架
│   ├── test_agent_task.py     # Agent 任务
│   ├── test_incremental_cache.py # 文件级增量 (C4)
│   ├── test_remote_cache.py   # 远程缓存 (C1)
│   └── ...                    # 共 27 个测试文件
│
├── knowledge/
│   ├── graph/
│   │   ├── index.tsv          # 287 条错误模式索引
│   │   ├── pre-scan-rules.yaml # 8 条预扫描规则
│   │   ├── C001-C530.kv       # 知识条目 (KV 格式)
│   │   └── draft/             # 协作者草稿区
│   ├── doc/
│   │   └── C001-C530.md       # 详细文档 (MD 格式)
│   ├── FAQ.md                 # 6 类常见问题
│   ├── WORKFLOW.md            # 构建工作流手册
│   └── operations/            # 运维分析文档
│       ├── integration-guide.md
│       └── runtime_api_reference.md
│
├── docs/                      # Python API 参考
│   └── api.md                 # pydoc 风格 API 文档
│
├── archives/                  # 构建档案 (TPC 三方库目录结构)
│   ├── TPC_DIRECTORY_SPEC.md  # 113 库清单 + 规范
│   ├── a/ ... z/              # 26 字母分组目录
│   ├── .build-cache/          # 构建缓存 (SHA256)
│   └── .incremental/          # 增量构建状态
│
├── ci/cangjie/                # CI/CD 脚本
│   ├── setup.sh               # 环境初始化
│   ├── build_and_test.sh      # 构建 + 测试
│   └── upload.sh              # 产物上传
│
├── .atomcode/                 # AtomCode 集成
│   ├── skill.yaml             # Skill 注册清单
│   └── config.json            # Agent 配置模板
│
├── SKILL.md                   # Agent 契约 (15 条铁律 R1-R15)
├── .gitignore                 # 12 类忽略规则
├── README.md                  # 本文档
├── CONTRIBUTING.md            # 贡献指南
├── KNOW_YOUR_WHY.md           # 项目哲学
├── SUMMARY.md                 # 统计仪表盘
├── run.bat                    # Windows 启动器
│
├── references/                # 参考资料
│   └── cangjie-corpus/        # 仓颉语言语料库 (manual/libs/ohos/tools)
└── templates/                 # 项目模板 (lib/cli/ffi)
```

---

## 知识图谱

### 六大类别

| 类别 | 代码范围 | 条目数 | 典型错误 |
|------|----------|:---:|----------|
| **编译错误** | C001-C099 | **188** | 泛型推断失败、型变规则违反、模式不穷举、String API 差异 |
| **运行时错误** | C500-C599 | **28** | 空引用、死锁、内存泄漏、数据竞争、FFI 损坏 |
| **平台错误** | C200-C299 | **21** | macOS dylib 隔离、HarmonyOS ELF 签名 |
| **工具链错误** | C400-C499 | **19** | cjpm.toml 语法错误、ICE 编译器崩溃 |
| **依赖错误** | C300-C399 | **16** | cjpm.lock 冲突、stdx 版本不兼容 |
| **链接错误** | C100-C199 | **15** | 符号缺失、库架构不匹配、LTO 失败 |

> 分类范围与 `scripts/cjc/config.py` 的 `ERROR_CATEGORIES` 保持一致；条目数按 `knowledge/graph/*.kv` 实际统计。

### 五维评分引擎 (engine_v2)

```
错误输入 → 词元分解 → 粗筛 (关键词 40% + Jaccard 30% + 阶段加权 15%)
       → 精排 (root_cause/solution 加载)
       → 方案生成 (action + steps)
       → 原则过滤 (平台感知)
       → RAG 兜底 (CangjieCorpus 30 std 模块全文检索)
       → 输出 (confidence: high/medium/low | module: io/collection/...)
```

---

## CLI 命令参考 (45 命令)

### 项目管理

| 命令 | 说明 |
|------|------|
| `init <project> <version>` | 注册新项目 |
| `init <project> <version> --template=lib\|cli\|ffi` | 从模板脚手架创建项目 (D1) |
| `init <project> --check-env` | 注册前自动检查依赖工具 |
| `status <project>` | 查看项目状态 |
| `build <project> [version]` | 完整构建 (11 步管线) |
| `build <project> --resume-from=StepN` | 从中断点恢复 |
| `package <project> [version]` | 打包构建产物 (自动推送到 cj-pkgs) |
| `finish <project> [status]` | 收尾归档 |
| `decompose <project>` | 适配任务自动拆解 (D3) |
| `verify-build <project> [--rework=N]` | 质量门禁验证 (G0-G6, 含自动打回) |
| `rollback <project> [--list]` | 一键回滚到上次构建前 (F6) |

### 编译 / 测试 / 检查

| 命令 | 说明 |
|------|------|
| `test <project>` | 运行测试 (Step5) |
| `lint <project>` | 静态检查 cjfmt + cjlint (Step6) |
| `cov <project>` | 覆盖率报告 (Step7) |
| `pre-scan <project>` | 预编译风险扫描 (Step2.5) |
| `resolve-deps <project>` | 解析 cjpm.toml 依赖 |
| `resolve-deps --install <project>` | 安装缺失依赖 |

### 智能诊断

| 命令 | 说明 |
|------|------|
| `engine "<error>"` | 错误匹配 (287 条知识图谱) + 修复建议 |
| `root-cause <project>` | 构建失败根因分析 (F2) |
| `root-cause analyze <step> "<err>"` | 直接分析错误根因 |
| `auto-fix "<error>"` | AI 生成编译错误修复建议 (F4) |
| `auto-fix --status` | 查看 LLM 配置状态 |
| `graph list` | 列出 287 条知识图谱条目 |
| `graph add --draft` | 添加知识图谱草稿 |
| `graph validate` | 校验条目完整性 |
| `graph metrics` | 知识图谱质量度量 |
| `corpus status` | 查看 CangjieCorpus RAG 状态 |
| `corpus sync` | 同步 CangjieCorpus |
| `auto-learn [list\|drafts]` | 自动学习闭环 (A2) |
| `kg-health [metrics\|lookups\|outcomes]` | 知识图谱健康度量 (A3) |

### 可观测性

| 命令 | 说明 |
|------|------|
| `metrics` | 构建耗时报告 |
| `metrics anomalies` | 异常检测 |
| `metrics history` | 最近 50 次构建历史 |
| `dashboard [path]` | 生成 HTML 可视化仪表盘 (含 Gantt 图) |
| `summary` | 自动生成 SUMMARY.md |
| `serve [--port=8765] [--poll=5]` | SSE 实时监控服务 |
| `serve --install` | 安装为系统服务 (systemd/launchd) |
| `trace <artifact>` | 构建溯源 (E4) |

### 多平台 / 移植

| 命令 | 说明 |
|------|------|
| `platform detect` | 平台检测 |
| `platform env` | 推荐环境变量 |
| `platform cross <target>` | 生成交叉编译配置 |
| `adapt-hos <project_path>` | 适配 HarmonyOS 项目结构 (D4) |
| `port analyze <git-url>` | 分析 Java/Kotlin 仓库结构 (D2) |
| `port scaffold <project>` | 生成移植脚手架 |
| `port plan <project>` | 生成 G5 映射表 + PORT_TRACKER.md |
| `port list` | 列出所有移植项目 |

### 批量调度 / AI Agent

| 命令 | 说明 |
|------|------|
| `dispatch plan <p1> [p2...]` | 生成批量构建计划 |
| `dispatch run <p1> [p2...] --parallel N` | 并行批量构建 |
| `dispatch status` | 批量构建进度 |
| `agent spawn <proj> [ver]` | 生成子Agent上下文 |
| `agent dispatch <p1> [p2...]` | 委派子Agent并行编译 |
| `agent report <proj> [ver]` | 子Agent上报结果 |
| `agent collect [task-id...]` | 主Agent汇总检查 |
| `agent status` | 子任务状态 |
| `agent topology` | Agent 拓扑视图 (B1) |
| `agent memory [stats\|recall\|list]` | Agent 记忆持久化 (B3) |
| `agent super-collect` | 跨分区超级汇总 (B4) |
| `skills sync/list/use/inject/resolve` | CangjieSkills 管理 + 技能解析 |
| `skills create/export/install/info/search` | 技能市场 (B2) |
| `workflow-check [project]` | W1-W5 工作流合规检查 |
| `track <dir> [snapshot\|scan]` | 源码编辑追踪 |

### 缓存 / 增量 / 补丁

| 命令 | 说明 |
|------|------|
| `cache [status\|push\|pull\|check]` | 本地/远程构建缓存管理 (C1) |
| `incremental check/save/report/graph` | 文件级增量构建 (C4) |
| `refresh-patch <project> [--auto\|--list\|--apply\|--check]` | 补丁管线管理 |
| `refresh-patch <project> --conflicts` | 检测补丁冲突 (F5) |

### 版本 / CHANGELOG / 清理 (P1)

| 命令 | 说明 |
|------|------|
| `version` | 显示当前版本 |
| `version bump [major\|minor\|patch]` | 自动 bump 版本号 (更新 VERSION/pyproject/Dockerfile) |
| `version set <x.y.z>` | 设为指定版本 |
| `changelog generate [--since=<tag>]` | 从 git log 自动生成 CHANGELOG.md |
| `changelog show` | 查看 CHANGELOG 摘要 |
| `archives cleanup [--days=N] [--dry-run]` | 清理过期构建产物 (TTL) |
| `archives status` | 查看 archives 磁盘占用 |

### 预编译包 / SBOM / 知识图谱同步 (P1-P3)

| 命令 | 说明 |
|------|------|
| `install <pkg> [version]` | 安装预编译包 |
| `install --list` | 列出所有可用预编译包 |
| `cj-pkgs list` | 列出本地预编译包 |
| `cj-pkgs install <pkg> [version]` | 安装预编译包 (不依赖 BUILD_STEPS) |
| `cj-pkgs git-push [--push]` | 提交并推送到 cj-pkgs 远程仓库 |
| `cj-pkgs push\|pull\|exists <url>` | cj-pkgs:// 协议缓存管理 |
| `sbom collect [--output=path]` | 收集所有项目 SBOM (P3) |
| `sbom summary` | SBOM 聚合摘要 |
| `sbom list` | 列出所有 SBOM 文件 |
| `kg-sync status\|push\|pull\|stats` | 知识图谱增量同步到远程 (P1) |
| `kg-cluster [list\|info\|similar\|query]` | 跨项目知识迁移 (A4) |
| `kg-cluster auto` | 自动触发跨项目知识迁移 |
| `kg-cluster preload <project>` | 预加载项目相关知识 |
| `kg-cluster rebuild` | 强制重建向量缓存 |

### CI / 插件

| 命令 | 说明 |
|------|------|
| `ci-init [--workflow=ci\|release]` | 生成 GitHub Actions 模板 |
| `plugin list/info/enable/disable` | 插件市场管理 (D3) |
| `plugin install/search/create` | 插件安装/搜索/创建 |

### 文档生成 / 溯源

| 命令 | 说明 |
|------|------|
| `docgen <project> [version]` | 从仓颉源码自动生成项目文档 (D5) |
| `topology <project_dir>` | 依赖拓扑排序 |

### 移植 / 插件 / 其他

| 命令 | 说明 |
|------|------|
| `port analyze <git-url>` | 分析远程仓库结构 (D2) |
| `port scaffold <project>` | 生成移植脚手架 |
| `port plan <project>` | 生成 G5 映射表 |
| `port list` | 列出移植项目 |
| `plugin list/info/enable/disable` | 插件市场管理 (D3) |
| `plugin install/search/create` | 插件安装/搜索/创建 |

### 版本 / CHANGELOG / 清理

| 命令 | 说明 |
|------|------|
| `version [bump\|set\|show]` | 版本号统一管理 (bump major/minor/patch) |
| `changelog generate [--since=<tag>]` | 从 git log 自动生成 CHANGELOG.md |
| `changelog show` | 查看 CHANGELOG 摘要 |
| `archives cleanup [--days=N] [--dry-run]` | 清理过期构建产物 (TTL 策略) |
| `archives status` | 查看 archives/ 磁盘占用 |

### 预编译包 / SBOM / 知识图谱同步

| 命令 | 说明 |
|------|------|
| `cj-pkgs list` | 列出本地可用预编译包 |
| `cj-pkgs install <pkg> [version]` | 安装预编译包 |
| `cj-pkgs git-push [--push]` | 提交并推送到 cj-pkgs 远程仓库 |
| `cj-pkgs push\|pull\|exists <url>` | cj-pkgs:// 协议缓存管理 |
| `sbom collect [--output=path]` | 收集所有项目的 SBOM |
| `sbom summary` | SBOM 聚合摘要 |
| `sbom list` | 列出所有 SBOM 文件 |
| `kg-sync status\|push\|pull\|stats` | 知识图谱增量同步到远程 |
| `plugin install/search/create` | 插件安装/搜索/创建 |
| `auto-learn [list\|drafts]` | 自动学习草稿管理 (A2) |
| `ci-init` | 生成 GitHub Actions 模板 |
| `kg-cluster` | 知识聚类与跨项目预加载 (A4) |

---

## 构建管线

```
Step 1      项目注册 + 源码获取 + 备份 + 历史补丁应用 + Skills注入 + 编辑追踪快照
Step 2      工作流合规检查 + 依赖解析与安装 (cjpm.toml + 拓扑排序)
Step 2.5    预构建风险扫描 (仓颉版本/FFI 库/stdx 兼容/跨平台)
Step 3      环境配置 (CC/CXX/交叉编译参数)
Step 4＊    cjpm build 编译 (构建缓存 + 增量跳过 + engine v2 错误诊断)
Step 5 ⚡   cjpm test 测试
Step 6 ⚡   cjfmt + cjlint 检查                ┐
Step 7 ⚡   cjcov 覆盖率                        ┘ 三步并行执行 (ThreadPoolExecutor)
Step 8      打包归档 (Strip瘦身 + SHA256签名 + {name}-{ver}-{platform}-{arch}.tar.gz)
Step 9      部署验证 (解压 + 产物检查 + 可执行文件识别)
Step 10     收尾归档 (补丁生成 + G0-G6 门禁 + 知识缺口检查 + 编辑变更报告 + 摘要 + 定稿)
```

> ＊ 步骤 4 支持构建缓存 (src_hash 匹配时跳过) 和增量构建 (步骤级 hash)  
> ⚡ 步骤 5-7 三步骤并行执行，节省约 30% 构建时间

### HANDOFF 恢复机制

编译中断后自动记录状态到 `.build-contexts/`，可通过 `--resume-from=StepN` 从断点恢复。

### 质量门禁

| 门禁 | 检查内容 | 不通过后果 |
|------|----------|-----------|
| G0 | 项目能干净构建 | 不允许进入下一步 |
| G1 | 构建产物完整 (二进制/库/头文件) | 不允许打包 |
| G2 | 功能可用 (所有测试通过) | 标注警告 |
| G3 | 跨平台可移植性 | 标注平台限制 |
| G4 | 档案完整 (manifest/报告/笔记) | 标注待完善 |
| **G5** | **功能完备性 (扫描.cj模块/类/函数/TODO)** | **完成率<50% → ❌ 打回重做** |
| **G6** | **API 覆盖与测试映射 (REVIEW_SKILL.md)** | **API覆盖率<80% → ❌ 打回重做** |

> `verify-build --rework=N`: 门禁失败时自动注入 notes.md 打回记录、重跑 build 管线、最多重试 N 次

---

## 多平台支持

| 平台 | 检测方式 | 特异规则 | 交叉编译目标 |
|------|----------|----------|-------------|
| **macOS** | `uname -s` = Darwin | dylib 隔离、xattr 签名 | `--target=x86_64-apple-darwin` |
| **Linux** | `uname -s` = Linux | glibc vs musl、seccomp | `--target=x86_64-linux-gnu` |
| **Windows** | `uname -s` = MINGW*/MSYS* | 长路径 MAX_PATH、CRLF | `--target=x86_64-windows-msvc` |
| **HarmonyOS** | `/etc/harmonyos-release` | /tmp 只读、ELF 签名、SELinux | `--target=aarch64-linux-ohos` |

---

## AI Agent 集成

### AtomCode (推荐)

```bash
sh scripts/setup_wizard.sh
atomcode -y
# 标准提示词: 加载 build_in_cangjie SKILL 编译 XXX 项目
```

### 子Agent协作框架 (v2 新增)

支持主Agent→子Agent委派模式，适用于并行编译多个项目：

```bash
# 1. 主Agent生成子Agent上下文（含SKILL铁律 + 技能注入）
python3 cjc-run.py agent spawn m/markdown4cj 1.0.0

# 2. 主Agent委派子Agent并行编译并自动汇总
python3 cjc-run.py agent dispatch m/markdown4cj s/string-utils-cj

# 3. 子Agent上报结构化结果到 _agent_tasks/
python3 cjc-run.py agent report m/markdown4cj 1.0.0

# 4. 主Agent汇总检查 G0-G6，不合格自动打回
python3 cjc-run.py agent collect

# 5. 查看所有子任务状态
python3 cjc-run.py agent status
```

典型主Agent→子Agent协作流程：
```
主Agent
  ├─ agent spawn <project>        # 生成上下文（SKILL + G0-G6 + 动态技能）
  ├─ agent dispatch <p1> <p2>...  # 并行委派编译
  │   ├─ 子Agent 1: build → verify → report  ✅
  │   └─ 子Agent 2: build → verify → report  ❌ (G5<50%)
  ├─ agent collect                 # 汇总检查
  │   └─ ❌ 自动打回重做 (--rework=3)
  └─ agent status                  # 查看最终状态
```

### Magic-CLI

```bash
python3 cjc-run.py agent magic-cli my-project 0.1.0
# 输出 4 种自然语言触发句
```

### ACEHarness

```bash
python3 cjc-run.py agent aceharness my-project 0.1.0
# 输出 JSON 工作流步骤 (type/shell/timeout/retry/handoff)
```

---

## 双仓库协作

```
build_in_cangjie                         cj-pkgs (独立仓库)
═══════════════════════════════        ═══════════════════════════
编译框架 + 知识库 + Skills + 插件      预编译包分发 + 一键安装 + 移植计划
cjc-run.py build → package           → cj-pkgs release-manager upload
                                     → install 命令: 本地目录 / AtomGit Releases
```

```bash
# 构建 + 打包 (自动 Strip + SHA256)
python3 cjc-run.py build my-project 0.1.0

# 发布到 cj-pkgs (独立仓库, 通过 AtomGit Releases 或本地目录)
python3 cjc-run.py install my-project --source=atomgit

# 用户安装 (自动 SHA256 校验)
python3 cjc-run.py install my-project
```

---

## 可观测性

### 结构化日志

```bash
export CJC_JSON_LOG=1                     # 启用 JSON Lines 日志
export CJC_JSON_LOG_FILE=build.jsonl      # 可选: 写入文件
python3 cjc-run.py build my-project 0.1.0
```

### 构建耗时分析

```bash
python3 cjc-run.py metrics                # 步骤级性能报告
python3 cjc-run.py metrics anomalies      # 异常变慢检测
python3 cjc-run.py metrics history        # 最近 50 次构建趋势
```

### HTML 仪表盘

```bash
python3 cjc-run.py dashboard              # 生成 archives/dashboard.html
```

---

## 项目规模

| 指标 | 数值 |
|------|------|
| Python 模块 | **67 个** (55 主模块 + 12 steps 子包) |
| CLI 命令 | **45 个** (v12.2.0, 含 P0-P3 新增命令) |
| 测试用例 | **1226 个** (89 文件, 13s) |
| 知识图谱条目 | **287 条** (index.tsv) |
| KV 知识文件 | 287 个 |
| 质量门禁 | **7 道** (G0-G6, 含自动打回) |
| SKILL 铁律 | 15 条 |
| 预扫描规则 | 8 条 |
| 支持平台 | 4 个 |
| TPC 库清单 | 113 个 |
| PORTS_PLAN 移植计划 | **188 个** 库 |
| 仓颉原生模块 | 7 个 (.cj) |
| 插件模板 | 3 个 (+ 脚手架生成) |
| 运维文档 | 2 篇 |
| 构建缓存 | SHA256 + 步骤/文件/符号三级增量 |
| 打包签名 | Strip + SHA256 + CycloneDX SBOM |
| 远程缓存 | cj-pkgs / HTTP / 本地文件

---

## 贡献指南

欢迎通过 Issue / PR 参与贡献：

- **提交 Issue**: 报告 Bug、提出功能建议、认领 TPC 库适配任务
- **提交 PR**: Fork → 创建分支 → 修改 → 提交 PR (遵循 TPC 命名规范)
- **扩充知识图谱**: 在 `knowledge/graph/` 下添加 KV 文件 + 更新 `index.tsv`
- **开发插件**: 参考 `plugins/__init__.py` 模板，使用 `@step` 装饰器
- **运行测试**: `pytest tests/ -v` (提交 PR 前必须全部通过)

详见 [CONTRIBUTING.md](./CONTRIBUTING.md)。

---

> Copyright (c) 2026 CodexBai & allincoding
>
> [项目仓库](https://atomgit.com/CodexBai/build_in_cangjie) · [预编译包](https://atomgit.com/CodexBai/cj-pkgs) · [版本变更](./CHANGELOG.md) · [工作流手册](./knowledge/WORKFLOW.md) · [项目哲学](./KNOW_YOUR_WHY.md) · [Agent契约](./SKILL.md) · [统计仪表盘](./SUMMARY.md)
