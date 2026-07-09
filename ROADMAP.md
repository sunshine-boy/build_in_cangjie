# ROADMAP — build_in_cangjie 架构演进路线图

> **最后更新**: 2026-07-04

## 总体架构

```
Python 框架 (cjc-run.py)     ← 当前主力 (v12.1)
  └── 完整功能: 知识图谱/Agent/质量门禁/SBOM/… 

仓颉原生 (cj-runner)          ← v12 开始并行开发
  └── 基础管线已完成: 10 步 build/test/lint/cov/prescan
  └── 高级功能待移植
```

## 阶段计划

### Phase 1 — Python MVP ✅ (v1.0–v6.0)
- Python 原型框架，验证 10 步管线 + 知识图谱 + 平台支持
- **已完成**

### Phase 2 — Python 功能完备 ✅ (v7.0–v12.1)
- 批量调度、Agent 协作、RAG、SBOM、质量门禁
- 1226+ 测试用例，89 测试文件
- **已完成**

### Phase 3 — 仓颉原生起步 🚧 (v13.0) ← 当前阶段
**目标**: `cj-runner build` 可用，基础管线完整

| 模块 | Python (cjc-run.py) | 仓颉 (cj-runner) | 状态 |
|------|--------------------|------------------|------|
| 项目注册 | `registry.py` | `registry.cj` | ✅ 完成 |
| 10 步管线 | `driver.py` + `steps/` | `builder.cj` | ✅ 完成 |
| 依赖解析 | `runner.py` | `builder.cj` (Step2) | ✅ 完成 |
| 编译 | `run_cmd("cjpm build")` | `builder.cj` (Step4) | ✅ 完成 |
| 测试/Lint/覆盖率 | `runner.py` | `builder.cj` (Step5-7) | ✅ 完成 |
| 打包 | `package_builder.py` | `builder.cj` (Step8) | ⚠️ 基础 tar，无 SHA256/SBOM |
| 部署验证 | `steps/step9_verify.py` | `builder.cj` (Step9) | ⚠️ 基础检查，无解压验证 |
| 收尾 | `finish.py` | `builder.cj` (Step10) | ⚠️ 基础状态更新，无编辑追踪/工作流检查 |

### Phase 4 — 高级功能移植 🎯 (v14.0–v15.0)

| 功能 | Python 模块 | 仓颉移植目标 | 优先级 |
|------|-----------|-------------|--------|
| 错误知识图谱匹配 | `engine_v2.py` + `kg_index.py` | `matcher.cj` | P0 |
| G0-G5 质量门禁 | `verify.py` | `builder.cj` (Step10 增强) | P0 |
| 预扫描规则 | `pre_scan.py` | `builder.cj` (Step2.5 增强) | P1 |
| 构建缓存 | `cache.py` | `cache.cj` | P1 |
| CycloneDX SBOM | `package_builder.py` | `builder.cj` (Step8 增强) | P1 |
| 构建指标 | `build_metrics.py` | `metrics.cj` | P2 |
| 补丁管线 | `patch_pipeline.py` | `patch.cj` | P2 |
| HANDOFF 协议 | `utils.print_handoff` | `builder.cj` 已有基础 | P2 |
| RAG 兜底 | `corpus_rag.py` + `vector_recall.py` | `rag.cj` | P3 |
| 远程缓存 | `remote_cache.py` | `cache.cj` | P3 |
| 批量调度 | `dispatch_v2.py` | `dispatcher.cj` | P3 |

### Phase 5 — AI 原生集成 🚀 (v16.0+)

| 功能 | Python 模块 | 仓颉移植目标 | 优先级 |
|------|-----------|-------------|--------|
| Agent 协作框架 | `agent_runner.py` + `agent_spawn.py` + `agent_collect.py` | `agent.cj` | P3 |
| AI 自动修复 | `auto_fix.py` (LLM 调用) | `auto_fix.cj` | P3 |
| 自动学习闭环 | `auto_learn.py` | `learn.cj` | P4 |
| Agent 记忆 | `agent_memory.py` | `memory.cj` | P4 |

## 迁移原则

1. **Python 框架持续运行** — 在仓颉原生功能完全覆盖前，Python 版本不间断服务
2. **逐模块替换** — 每完成一个模块的仓颉移植，cj-runner 就接替对应功能
3. **接口兼容** — 仓颉模块的输出格式与 Python 版本保持一致，便于混合运行
4. **先核心后外围** — 编译管线 → 知识图谱 → AI 能力的优先级顺序

## 如何贡献

- Python 框架开发: `scripts/cjc/*.py`
- 仓颉原生开发: `scripts/cj-runner/src/*.cj`
- 新功能请在 Python 框架中先行验证，再移植到仓颉
- 参见 [CONTRIBUTING.md](./CONTRIBUTING.md) 和 [docs/api.md](./docs/api.md)
