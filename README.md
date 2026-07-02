# build_in_cangjie

**仓颉语言 AI 智能化编译与移植框架**

> 让仓颉项目从"能编译"走向"可重复构建、可知识沉淀、可批量归档"

[![Cangjie](https://img.shields.io/badge/Cangjie-1.0.0-blue)](https://cangjie-lang.cn/)
[![Python](https://img.shields.io/badge/Python-3.12+-green)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-purple)](./LICENSE)

---

## 核心特点

- 🤖 **AI 驱动构建** — 通过 Cangjie Magic Agent 自主执行 10 步构建管线
- 📚 **知识自增长** — 每编译一个项目，错误知识图谱就多一条经验
- 🔍 **预扫描检测** — 构建前自动检测平台兼容性和环境风险
- 🎯 **五阶段错误引擎** — 编译报错自动匹配知识图谱，给出修复方案
- ✅ **质量门禁** — G0-G4 五道质量检查确保产出质量
- 📦 **打包归档** — 标准化构建产物归档管理
- 🔄 **断点续建** — 构建中断后从任意步骤恢复

## 快速开始

```bash
# 注册新项目
python3 cjc-run.py init example/my-app 1.0.0

# 完整构建
python3 cjc-run.py build example/my-app 1.0.0

# 查看状态
python3 cjc-run.py status example/my-app

# 从中断恢复
python3 cjc-run.py build example/my-app --resume-from=Step4
```

## 命令列表

| 命令 | 说明 |
|------|------|
| `init <project> <version>` | 注册新项目 |
| `status <project>` | 查看构建状态 |
| `build <project> [version]` | 完整 10 步构建 |
| `build --resume-from=StepN` | 从中断点恢复 |
| `pre-scan <project>` | 预构建风险扫描 |
| `engine "<error>"` | 错误知识图谱匹配 |
| `graph list` | 列出所有知识条目 |
| `graph add --draft` | 添加知识图谱草稿 |
| `verify-build <project>` | G0-G4 质量门禁 |
| `dispatch plan <p1> <p2>` | 批量构建计划 |

## 项目结构

```
build_in_cangjie/
├── cjc-run.py               # CLI 入口
├── SKILL.md                 # AI Agent 契约
├── scripts/cjc/             # 核心模块（10+ 模块）
├── knowledge/graph/         # 知识图谱（50+ 错误模式）
├── archives/                # 项目构建档案
└── references/              # 参考资料
```

## 与仓颉生态

| 工具 | 关系 |
|------|------|
| Cangjie Magic | Agent 框架 → AI 自主执行构建 |
| Magic-CLI | 命令行入口 → 自然语言触发构建 |
| ACEHarness | 工作流编排 → 批量构建任务 |
| CangjieCorpus | 知识基座 → 编译器 API 参考 |
| CangjieSkills | Agent Skills → 构建技能注入 |

---

> Made for Cangjie developers. Let AI handle the build, you focus on the code.
