# KNOW_YOUR_WHY.md

## 为什么存在 build_in_cangjie

仓颉生态已经相当完善——我们有 Cangjie Magic 做 Agent 开发、Magic-CLI 做命令行助手、ACEHarness 做工作流编排、CangjieCorpus 做知识基座。

但我们缺少的是一件事：**把每一次仓颉项目的编译经验沉淀为系统化的知识图谱，让 AI 能自主完成从源码到分发的全流程。**

这就是 build_in_cangjie 的使命。

## 成功标准

1. **一个新人能在 5 分钟内跑通第一个项目的完整构建** — 从 `init` 到 `finish`
2. **编译报错后 80% 的情况能在知识图谱中找到方案** — 不用从头调试
3. **每完成一个项目，知识图谱就增长一条经验** — 知识自增长

## 设计哲学

- **零外部依赖** — 所有逻辑纯 Python 实现
- **知识自增长** — 第一次编译需要调试，第十次只需查档案
- **边做边记** — 编译过程中实时记录，不依赖事后回忆
- **契约驱动** — SKILL.md 定义 AI Agent 不可违背的铁律

## 灵感来源

本项目设计和架构大量借鉴了 [build_in_harmonyos](https://gitcode.com/OpenHarmonyPCDeveloper/build_in_harmonyos) 的成熟理念：
- 知识图谱 + 错误引擎
- 多步编译管线 + HANDOFF 恢复
- 质量门禁 + 档案管理
- SKILL.md 契约 + AI Agent 集成

我们将其核心设计迁移到了仓颉语言生态中。
