# build_in_cangjie — 仓颉编译智能工作站

> **C**ang**J**ie **P**C **D**eveloper Community (CJPCD)
>
> AI 驱动的仓颉语言自动化编译与移植框架

[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](./LICENSE)
[![Cangjie](https://img.shields.io/badge/cangjie-1.0.5+-orange)](https://developer.huawei.com/consumer/cn/cangjie/)
[![Python](https://img.shields.io/badge/python-3.9+-blue)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Win%20%7C%20HarmonyOS-green)]()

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
11. [项目规模](#项目规模)
12. [贡献指南](#贡献指南)

---

## 项目简介

**build_in_cangjie** 是面向仓颉（Cangjie）语言的 AI 智能化编译与移植框架。它借鉴了 [build_in_harmonyos](https://atomgit.com/OpenHarmonyPCDeveloper/build_in_harmonyos) 的成熟设计理念——"编一次、记一次、下次更快"——将这一思想完整迁移到仓颉生态中。

### 解决的问题

| 痛点 | 解决方案 |
|------|----------|
| 仓颉编译错误排障靠口口相传 | 267 条知识图谱 + 五维评分自动匹配修复 |
| 跨平台构建配置繁琐 | `platform.py` 四平台自动检测 + 预扫描 |
| 批量构建无从下手 | `dispatch_v2.py` ThreadPoolExecutor 并行调度 |
| AI Agent 缺乏仓颉上下文 | `agent_runner.py` 自动生成 Skill Prompt |
| 构建经验无法沉淀 | `patch_pipeline.py` 补丁管理 + HANDOFF 断点恢复 |

### 设计公式

```
AI (逻辑推理) + 结构化约束 (SKILL/铁律) + 经验闭环 (错误模式匹配) = 会成长的自动化工具
```

---

## 核心能力

```
┌─────────────────────────────────────────────────────────┐
│                 build_in_cangjie v1.0                    │
├─────────────────────────────────────────────────────────┤
│  CLI     │ 17 个命令: init/build/engine/platform/...    │
│  构建    │ 10 步管线: deps→pre-scan→test→package→verify │
│  知识库  │ 267 条错误模式 (编译/链接/平台/依赖/工具链/运行时) │
│  智能    │ engine_v2: TF-IDF + Jaccard 五维评分         │
│  平台    │ macOS / Linux / Windows / HarmonyOS 四平台   │
│  Agent   │ AtomCode + Magic-CLI + ACEHarness 三端集成   │
│  批量    │ dispatch_v2: ThreadPoolExecutor 并行调度     │
│  质量    │ G0-G4 五道门禁自动验证                       │
│  补丁    │ 生成→验证→应用→回滚                          │
│  CI/CD   │ setup.sh + build_and_test.sh + upload.sh     │
└─────────────────────────────────────────────────────────┘
```

---

## 快速开始

### 前提条件

| 组件 | 版本 | 说明 |
|------|------|------|
| 仓颉 SDK | 1.0.5+ | `cjpm` / `cjc` 工具链 |
| Python | 3.9+ | 框架运行环境 |
| Git | 2.x | 版本控制 |
| AtomCode | latest | AI 编码助手 (可选) |

### 一键安装 (推荐)

```bash
# 远程下载 + 执行 13 步安装向导 (自动检测工具链 / Git / SSH / AtomCode / Python / Skill 注册)
wget https://atomgit.com/CodexBai/build_in_cangjie/releases/download/%E7%8E%AF%E5%A2%83%E9%85%8D%E7%BD%AE%E5%90%91%E5%AF%BC/setup_wizard.sh && chmod 777 ./setup_wizard.sh && ./setup_wizard.sh
```

或本地执行：

```bash
# 克隆仓库
git clone git@atomgit.com:CodexBai/build_in_cangjie.git
cd build_in_cangjie

# 运行 13 步安装向导
sh scripts/setup_wizard.sh
```

### 手动安装

```bash
git clone git@atomgit.com:CodexBai/build_in_cangjie.git
cd build_in_cangjie

# 安装 Python 依赖 (仅需 pyyaml)
pip3 install pyyaml

# 验证
python3 cjc-run.py --help
```

### 首次构建

```bash
# 1. 注册项目
python3 cjc-run.py init my-project 0.1.0

# 2. 查看状态
python3 cjc-run.py status my-project

# 3. 构建
python3 cjc-run.py build my-project 0.1.0

# 4. 分析编译错误 (如有)
python3 cjc-run.py engine "unresolved reference to std.collection"

# 5. 质量验证
python3 cjc-run.py verify-build my-project 0.1.0

# 6. 打包
python3 cjc-run.py package my-project 0.1.0
```

---

## 工程架构

```
build_in_cangjie/
│
├── cjc-run.py                 # ★ CLI 统一入口 (17 个命令)
│
├── scripts/
│   ├── setup_wizard.sh        # 13 步环境配置向导 (AtomCode 版)
│   ├── setup_atomcode.sh      # 8 步 Skill 安装子脚本
│   ├── setup_atomcode.ps1     # Windows PowerShell 版
│   │
│   └── cjc/                   # 核心引擎 (28 个 Python 模块)
│       ├── driver.py          # 10 步构建管线
│       ├── engine.py          # 错误引擎 v1 (基础匹配)
│       ├── engine_v2.py       # 错误引擎 v2 (五维评分 + 平台感知)
│       ├── pre_scan.py        # 预扫描 (8 条规则)
│       ├── verify.py          # G0-G4 质量门禁
│       ├── platform.py        # 四平台检测 + 交叉编译
│       ├── dispatch_v2.py     # 并行批量调度
│       ├── topology.py        # Kahn 拓扑排序
│       ├── registry.py        # 项目注册管理
│       ├── dependency.py      # cjpm.toml 依赖解析
│       ├── package_builder.py # 打包流水线
│       ├── installer.py       # cj-pkgs 安装器
│       ├── patch_pipeline.py  # 补丁管道
│       ├── corpus_rag.py      # CangjieCorpus RAG 集成
│       ├── agent_runner.py    # Cangjie Magic / Magic-CLI / ACEHarness 适配
│       ├── atomcode_runner.py # AtomCode Skill 上下文
│       ├── skills_manager.py  # Skills 管理
│       ├── kb_quality.py      # 知识图谱质量检查
│       ├── edit_tracker.py    # Git diff 变更追踪
│       ├── workflow_checks.py # CI/CD 门禁检查
│       ├── finish.py          # 构建收尾 + 报告
│       ├── summary.py         # 报告汇总
│       ├── runner.py          # 构建执行器
│       │
│       └── cj-runner/         # ★ 仓颉原生构建执行器 (替代 Python 管线)
│           ├── cjpm.toml      #    Cangjie 包配置
│           └── src/
│               ├── main.cj    #    CLI 入口 (build/init/status/test/lint/cov)
│               ├── builder.cj #    10 步构建管线引擎
│               ├── config.cj  #    配置常量
│               ├── registry.cj#    项目注册与状态管理
│               ├── types.cj   #    共享类型定义
│               └── utils.cj   #    工具函数
│
├── config.py          # 全局配置
│       ├── knowledge.py       # 知识图谱读写
│       └── utils.py           # 公共工具
│
├── knowledge/
│   ├── graph/
│   │   ├── index.tsv          # 267 条错误模式索引
│   │   ├── pre-scan-rules.yaml # 8 条预扫描规则
│   │   └── C001-C527.kv       # 384 个知识条目 (KV 格式)
│   ├── doc/
│   │   └── C001-C527.md       # 267 个详细文档 (MD 格式)
│   ├── FAQ.md                 # 6 类常见问题
│   └── operations/
│       └── integration-guide.md # 5 种集成方式指南
│
├── archives/                  # 构建档案 (TPC 三方库目录结构)
│   ├── TPC_DIRECTORY_SPEC.md  # 113 库清单 + 规范
│   ├── a/ ... z/              # 26 字母分组目录
│   ├── standard/              # 标准库覆盖
│   ├── p/pinyin4cj/           # 示例: TPC 三方库
│   ├── h/hello4cj/            # 示例: xxx4cj 模式
│   ├── s/string-utils-cj/     # 示例: xxx-cj 模式
│   └── n/native-module-cj/    # 示例: HarmonyOS 原生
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
├── SKILL.md                   # Agent 契约 (10 条铁律)
├── .gitignore                 # 8 类忽略规则
├── README.md                  # 本文档
├── CONTRIBUTING.md            # 贡献指南
├── KNOW_YOUR_WHY.md           # 项目哲学
├── SUMMARY.md                 # 统计仪表盘
├── run.bat                    # Windows 启动器
│
├── references/                # 参考资料 (.gitkeep)
└── templates/                 # 项目模板 (.gitkeep)
```

---

## 知识图谱

### 六大类别

| 类别 | 代码范围 | 条目数 | 典型错误 |
|------|----------|--------|----------|
| **编译错误** | C001-C170 | 171 | 泛型推断失败、型变规则违反、模式不穷举、宏展开超限 |
| **链接错误** | C100-C114 | 15 | 符号缺失、库架构不匹配、LTO 失败、弱符号冲突 |
| **平台错误** | C200-C220 | 21 | macOS dylib 隔离、HarmonyOS ELF 签名、Windows 长路径 |
| **依赖错误** | C300-C315 | 16 | cjpm.lock 冲突、Git 认证失败、stdx 版本不兼容 |
| **工具链错误** | C400-C415 | 16 | cjpm.toml 语法错误、ICE 编译器崩溃、增量缓存损坏 |
| **运行时错误** | C500-C527 | 28 | 死锁、内存泄漏、数据竞争、FFI 损坏、序列化失败 |

### 五维评分引擎 (engine_v2)

```
错误输入 → 词元分解 → 粗筛 (关键词 40% + Jaccard 30% + 阶段加权 15%)
       → 精排 (root_cause/solution 加载)
       → 方案生成 (action + steps)
       → 原则过滤 (平台感知)
       → 输出 (confidence: high/medium/low)
```

---

## CLI 命令参考

### 项目管理

| 命令 | 说明 |
|------|------|
| `init <project> <version>` | 注册新项目 |
| `status <project>` | 查看项目状态 |
| `build <project> <version>` | 完整构建 (10 步管线) |
| `package <project> <version>` | 打包构建产物 |
| `verify-build <project> <version>` | 质量门禁验证 (G0-G4) |

### 智能诊断

| 命令 | 说明 |
|------|------|
| `engine "<error>"` | 错误匹配 + 修复建议 |
| `engine "<error>" --platform=macos` | 平台感知错误分析 |
| `engine "<error>" --verbose` | 详细评分输出 |
| `pre-scan <project>` | 预扫描平台兼容性 |
| `graph list` | 列出所有知识图谱条目 |
| `graph show <id>` | 查看特定知识条目 |

### 多平台

| 命令 | 说明 |
|------|------|
| `platform all` | 全平台检测 (系统+环境+兼容性) |
| `platform detect` | 仅平台检测 |
| `platform env` | 推荐环境变量 |
| `platform cross <target>` | 生成交叉编译配置 |

### 批量调度

| 命令 | 说明 |
|------|------|
| `dispatch plan <p1> [p2...]` | 生成批量构建计划 |
| `dispatch run <p1> [p2...] --parallel N` | 并行批量构建 |
| `dispatch status` | 批量构建进度 |

### AI Agent

| 命令 | 说明 |
|------|------|
| `agent gen-prompt <proj> <ver>` | 生成 AI Agent 构建提示词 |
| `agent magic-cli <proj> <ver>` | 生成 Magic-CLI 自然语言触发句 |
| `agent aceharness <proj> <ver>` | 生成 ACEHarness 工作流步骤 |
| `atomcode context` | 输出 AtomCode Skill 上下文 |
| `atomcode prompt <proj>` | 生成 AtomCode system prompt |
| `atomcode install` | 显示 AtomCode Skill 安装指南 |

### 拓扑 / 依赖

| 命令 | 说明 |
|------|------|
| `topology <project_dir>` | 依赖拓扑排序 (Kahn 算法) |
| `resolve-deps <project>` | 解析 cjpm.toml 依赖 |
| `install <pkg> [version]` | 从 cj-pkgs 安装预编译包 |

---

## 构建管线

```
Step 1  项目注册 ──→ 检查注册状态，创建档案目录
Step 2  依赖解析 ──→ 解析 cjpm.toml，拓扑排序，安装缺失依赖
Step 3  预扫描   ──→ 8 条规则: 仓颉版本/FFI 库/stdx 兼容/跨平台/dylib/TMPDIR
Step 4  构建     ──→ cjpm build，实时捕获错误，自动匹配知识图谱
Step 5  测试     ──→ cjpm test，记录覆盖率 (cjcov)
Step 6  Lint     ──→ cjlint 静态检查
Step 7  覆盖率   ──→ cjcov 报告生成
Step 8  打包     ──→ 生成 .tar.gz，DESTDIR 路径隔离
Step 9  部署验证 ──→ 解压→安装→功能快速验证
Step 10 收尾     ──→ 生成构建报告，更新 manifest，写入 notes
```

### HANDOFF 恢复机制

编译中断后自动记录状态，可通过 `cjc-run.py build <project> <version> --resume-from=StepN` 从断点恢复。

### 质量门禁

| 门禁 | 检查内容 | 不通过后果 |
|------|----------|-----------|
| G0 | 项目能干净构建 | 不允许进入下一步 |
| G1 | 构建产物完整 (二进制/库/头文件) | 不允许打包 |
| G2 | 功能可用 (所有测试通过) | 标注警告 |
| G3 | 跨平台可移植性 | 标注平台限制 |
| G4 | 档案完整 (manifest/报告/笔记) | 标注待完善 |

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
# 注册 Skill
sh scripts/setup_wizard.sh
# 启动
atomcode -y
# 标准提示词
加载 build_in_cangjie SKILL 编译 XXX 项目，用子任务完成...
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
build_in_cangjie (本仓库)              cj-pkgs (同级仓库)
═══════════════════════════════        ═══════════════════════════
编译框架 + 知识库 + Skills              预编译包分发 + 一键安装
cjc-run.py build → package           → cj-pkgs/release-manager upload
```

```bash
# 构建 + 打包
python3 cjc-run.py build my-project 0.1.0
python3 cjc-run.py package my-project 0.1.0

# 发布到 cj-pkgs
cp archives/x/my-project/0.1.0/packaging/*.tar.gz ../cj-pkgs/packages/
cd ../cj-pkgs && python3 release-manager upload packages/
```

---

## 项目规模

| 指标 | 数值 |
|------|------|
| Python 模块 | 29 个 (~200KB) |
| Shell 脚本 | 2 个 (~34KB) |
| CLI 命令 | 17 个 |
| 知识图谱条目 | 267 条 (index.tsv) |
| KV 知识文件 | 384 个 |
| 文档 | 6 篇 (README/CONTRIBUTING/KNOW_YOUR_WHY/SUMMARY/FAQ/集成指南) |
| 质量门禁 | 5 道 (G0-G4) |
| SKILL 铁律 | 10 条 |
| 预扫描规则 | 8 条 |
| 支持平台 | 4 个 |
| TPC 库清单 | 113 个 |

---

## 贡献指南

欢迎通过 Issue / PR 参与贡献：

- **提交 Issue**: 报告 Bug、提出功能建议、认领 TPC 库适配任务
- **提交 PR**: Fork → 创建分支 → 修改 → 提交 PR (遵循 TPC 命名规范)
- **扩充知识图谱**: 在 `knowledge/graph/` 下添加 KV 文件 + 更新 `index.tsv`
- **添加构建档案**: 遵循 `archives/TPC_DIRECTORY_SPEC.md` 规范

详见 [CONTRIBUTING.md](./CONTRIBUTING.md)。

---

> Copyright (c) 2024-2026 CangJie PC Developer Community (CJPCD)
>
> [项目仓库](https://atomgit.com/CodexBai/build_in_cangjie) · [使用指南](./build_in_cangjie使用指南.md) · [预编译包](https://atomgit.com/CodexBai/cj-pkgs)
