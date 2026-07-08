# build_in_cangjie SKILL.md

> **角色**: 仓颉语言 AI 编译 Agent 契约文档  
> **版本**: v1.3  
> **最后更新**: 2026-07-08

---

## §0 先决条件

### 0.1 环境要求
- 仓颉编译器 v1.0.5 LTS+
- Python 3.9+ (推荐 3.12+ 以启用 tarfile data filter 强化路径穿越防护)
- cjpm 命令可用
- （可选）clang/gcc 用于 FFI 项目

### 0.2 工作流规程 (W1-W5)

| 规程 | 内容 |
|------|------|
| **W1** | 每次构建前确保源码是最新版本 (`git pull`) |
| **W2** | 一个项目一个版本 = 一次完整构建 |
| **W3** | 本地验证通过后再提交 PR |
| **W4** | 构建完成必须检查知识图谱完整性 (KV+MD 配套) |
| **W5** | 打回重做协议可追溯：`rework_count`/`rework_history`/notes.md 打回记录一致 |

---

## §1 铁律（不可违背）

| 编号 | 铁律 |
|------|------|
| **R1** | 构建必须通过 `cjc-run.py build` 或 `cj-runner build` 执行，禁止手动 `cjpm build` |
| **R2** | 编译失败时先匹配知识图谱，匹配不到再调试 |
| **R3** | 每踩一个坑必须记录到 `notes.md` |
| **R4** | 每次发现新错误模式必须添加到知识图谱 |
| **R5** | Step 2.5 预扫描发现问题必须先解决再继续 |
| **R6** | 依赖缺失先查预编译包，不要立即从头编译 |
| **R7** | `cjpm build --clean` 是干净的构建验证方式 |
| **R8** | 所有对外发布的产物必须通过 G0-G6 质量门禁 |
| **R9** | 禁止手动 `tar czf` 打包，必须使用 `cjc-run.py package` |
| **R10** | 构建中断后必须使用 `--resume-from=StepN` 恢复，不要重新开始 |
| **R11** | **仓颉适配项目必须命名为 `{library_name}4cj`，归档在 `archives/{letter}/{library_name}4cj/` 目录下（`{letter}` 为库名首字母小写），禁止直接放在 `archives/` 根目录** |
| **R12** | **适配完成后，完整的仓颉源码必须归档在 `archives/{letter}/{library_name}4cj/{version}/src/` 下。`{letter}` 取库名首字母小写，例如 markdown4cj → archives/m/markdown4cj/1.0.0/** |
| **R13** | **必须完整实现上游仓库的「全部」功能模块，不得遗漏。每个上游 Java/Kotlin 模块必须有对应的 Cangjie 模块** |
| **R14** | **绝对禁止直接执行 `cjpm build`。只允许通过 `cjc-run.py build <project>` 或 `cj-runner build <project>` 触发编译** |
| **R15** | **每次提交前必须通过 `cjc-run.py workflow-check <project>` 检查，确认管线已完整执行** |

---

## §2 11 步构建决策树

```
开始
  │
  ├─ Step 1: 注册与源码获取
  │    ├─ 项目已注册? → 跳过注册
  │    ├─ 有 repo_url? → git clone
  │    └─ 无 repo_url? → 手动指定源码目录
  │
  ├─ Step 2: 依赖解析
  │    ├─ 有 cjpm.toml? → cjpm check → cjpm update
  │    └─ 无 cjpm.toml? → 跳过
  │
  ├─ Step 2.5: 预构建风险扫描
  │    ├─ 发现 error? → HANDOFF → 修复后恢复
  │    └─ 仅 warning? → 记录后继续
  │
  ├─ Step 3: 环境配置
  │    ├─ macOS? → 检查 dylib quarantine
  │    ├─ Windows? → 检查路径长度
  │    └─ Linux? → 默认配置
  │
  ├─ Step 4: cjpm build
  │    ├─ 成功? → 继续
  │    └─ 失败? → 匹配知识图谱 → 修复 → 否则 HANDOFF
  │
  ├─ Step 5: cjpm test
  │    ├─ 有测试? → 运行测试
  │    └─ 无测试? → 记录跳过
  │
  ├─ Step 6: cjfmt + cjlint
  │
  ├─ Step 7: cjcov 覆盖率
  │
  ├─ Step 8: 打包
  │    └─ cj-runner build（Step8）或 cjc-run.py package
  │
  ├─ Step 9: 部署验证
  │
  └─ Step 10: 收尾归档
       └─ G0-G6 质量门禁
```

---

## §3 HANDOFF 协议

当任何步骤失败且无法自动修复时，输出以下结构化中断块：

```
================================================================
  HANDOFF — 构建中断
================================================================
  PROJECT:        <project_id>
  VERSION:        <version>
  CURRENT_STEP:   <StepN>
  EXIT_REASON:    <错误描述>
  MISSING_DEPS:   <缺失依赖列表>
  RESUME_CMD:     cj-runner build <project> --resume-from=<StepN>
               # 或: cjc-run.py build <project> --resume-from=<StepN>
  TIMESTAMP:      <时间戳>
================================================================
```

---

## §4 质量门禁检查清单

| 门禁 | 检查项 | 通过条件 |
|------|--------|----------|
| **G0** | 干净构建 | `cjpm build --clean` 一次通过 |
| **G1** | 产物完整性 | `target/release/` 目录有 `.cjo` + 可执行产物 |
| **G2** | 功能可用 | `cjpm run` 或二进制执行后功能正常 |
| **G3** | 可移植性 | 至少 2 个平台编译通过 |
| **G4** | 档案完整性 | manifest 字段完整 + 源码完整归档 + notes.md 已关闭 |
| **G5** | **功能完备性** | **上游全部功能模块均已实现对应 Cangjie 模块，无遗漏** |
| **G6** | **API 覆盖与测试映射** | **逐函数比对: 上游公开 API ≥ 95% 有 Cangjie 对应；上游测试用例 ≥ 80% 有 Cangjie 验证手段** |

### G5 功能完备性检查细则

G5 用于确保仓颉适配版完整实现了上游仓库的「所有」功能，不允许选择性实现。

**检查步骤**：
1. 枚举上游仓库所有 Java/Kotlin 源文件，按模块分组
2. 建立上游模块 → Cangjie 模块映射表
3. 逐模块检查完成度：
   - 每个上游模块必须有对应的 Cangjie 模块（同名或同功能）
   - 每个上游模块内的核心类/接口必须有 Cangjie 对应实现
   - 允许因平台差异（Android → HarmonyOS）的 API 映射，但不允许功能缺失
4. 未完成模块必须在 `notes.md` 中明确记录为 **TODO**，并排期

**G5 判定标准**：
| 完成度 | 判定 | 操作 |
|--------|------|------|
| ≥ 90% 模块已完成 | ✅ PASS | 可归档发布 |
| 50% ~ 90% | ⚠️ 部分完成 | 需标记 TODO，继续迭代 |
| < 50% | ❌ FAIL | **打回重做**，必须全部完成 |

### G6 API 覆盖与测试用例映射检查细则

G6 用于确保仓颉适配版在**函数级 API** 和**测试用例级**均与上游一致，防止遗漏细粒度的功能或测试覆盖缺口。

**检查步骤**：

**阶段 A — API 覆盖率逐函数比对**
1. 枚举上游全部**公开**（`public`/`export`）函数、类、方法、常量，按文件/模块分组，形成 **上游 API 清单**
2. 枚举仓颉版 `src/` 下所有 `public` 声明（函数、类、方法、常量），形成 **Cangjie API 清单**
3. 逐项比对：
   - **缺失项**：上游有、Cangjie 无 → 标记 MISSING，记录差异原因
   - **签名偏差**：参数个数、参数类型、默认值、返回类型不相同 → 标记 MISMATCH
   - **行为等价性**：同名函数是否语义一致（如上游 `init()` 因关键字冲突改名 `initConsole()`，需注明映射关系）
4. 允许因语言特性（无重载、无关键字参数默认值等）导致的合理签名调整，但必须在 `notes.md` 或 `doc/design.md` 中记录设计决策

**阶段 B — 测试用例映射**
1. 枚举上游测试目录（`tests/`、`test/` 或 `src/test/`）下全部测试函数/用例，按模块分组
2. 枚举仓颉版验证手段：
   - 有独立 `cjpm test` 测试文件的 → 直接映射
   - 有 `demo.cj` 或类似可执行验证程序的 → 映射为 manual-test
   - 无任何验证手段的 → 标记 UNVERIFIED
3. 逐个对照：
   - 关键功能路径（正常路径 + 边界 + 异常路径）是否都有 Cangjie 对应
   - 上游的 parameterized test 变体是否至少有代表 case 覆盖
4. 记录映射表到 `doc/test_mapping.md`，格式：

```yaml
# doc/test_mapping.md 格式示例
upstream_test: "tests/test_ansi.py::TestFore::test_red_code"
  cangjie_verify: "src/demo.cj — ForeColor.Red.chars() 调用"
  status: ✅ covered

upstream_test: "tests/test_initialise.py::TestInit::test_strip_option"
  cangjie_verify: "src/initialise.cj — initConsole strip 参数存在"
  status: ✅ covered (参数静态验证)

upstream_test: "tests/test_ansitowin32.py::TestParser::test_csi_match_boundary"
  cangjie_verify: "(无对应)"
  status: ❌ missing
```

**G6 判定标准**：
| 维度 | 指标 | PASS | WARN | FAIL |
|------|------|------|------|------|
| API 覆盖率 | 上游公开 API 在 Cangjie 中有对应 | ≥ 95% | 80% ~ 95% | < 80% |
| API 签名正确率 | 有对应且签名匹配 | ≥ 90% | 70% ~ 90% | < 70% |
| 测试用例映射率 | 上游测试用例有 Cangjie 验证手段 | ≥ 80% | 50% ~ 80% | < 50% |

| 判定 | 操作 |
|------|------|
| 三项全部 PASS | ✅ 可归档发布 |
| 任一 FAIL | ❌ **打回重做**，补齐缺失 API 或测试 |
| 其余组合 | ⚠️ 在 `notes.md` 记录缺口，排期迭代 |

**产出物**：
- `doc/api_coverage.md` — API 逐函数比对报告
- `doc/test_mapping.md` — 测试用例映射表

---

## §5 知识图谱使用规范

### 5.1 匹配流程
1. 获取错误消息（stdout + stderr）
2. 运行 `cjc-run.py engine "<error>"`
3. 逐一验证匹配方案
4. 如果匹配成功，应用方案并验证
5. 如果匹配失败，创建新的知识条目

### 5.2 添加新条目
```bash
cjc-run.py graph add --draft
# 输入 ID、标题、类别、关键词、根因、方案
# 草稿进入 knowledge/graph/draft/
# 验证通过后提交 PR
```

### 5.3 KV 格式规范
```yaml
id: C###           # 唯一编号
title: "..."         # 简短标题
category: compile    # 类别
severity: error      # error/warning
match_keywords: "..." # 逗号分隔关键词
root_cause: |        # 根因分析
solution: |          # 解决方案
verify: "..."        # 验证命令
principles: [...]    # 相关原则编号
```

---

## §6 最佳实践

1. **先查档案再动手** — 可能已有其他人完成同样项目的构建
2. **缺依赖先查预编译包** — 避免编译链过长
3. **每改一个源码文件立即记录** — 构建完成后容易遗忘
4. **遇到新错误沉淀到知识库** — 下次相同错误直接匹配
5. **cjpm test 失败不阻塞发布** — 记录原因即可
6. **macOS 上首次运行前检查 dylib** — 执行 quarantine 清理
7. **仓颉适配必须 `{name}4cj` 命名** — 遵循 TPC 规范
8. **源码也必须归档** — 确保可复现构建

### 6.1 Python import 约定

> 此约定适用于所有 `scripts/cjc/` 下的 Python 模块。

| import 位置 | 适用场景 | 示例 |
|-------------|---------|------|
| **模块顶层** | 核心依赖：`config`、`utils`、`driver.step`、`kg_index` | `from .config import BUILD_STEPS` |
| **函数内 — 冷路径** | `except` 分支、try 内的可选集成检查 | `except: from ..engine_v2 import ...` |
| **函数内 — 循环规避** | 双向依赖模块（`agent_runner → driver`） | `def f(): from .driver import ...` |

禁止将运行热路径的核心依赖放在函数体内重复导入。

---

## §7 相关文档

- [KNOW_YOUR_WHY.md](./KNOW_YOUR_WHY.md) — 项目哲学
- [REVIEW_SKILL.md](./REVIEW_SKILL.md) — 审核 Agent 独立技能契约（G6 执行协议）
- [CONTRIBUTING.md](./CONTRIBUTING.md) — 贡献指南
- [knowledge/operations/](./knowledge/operations/) — 运维知识
- [references/](./references/) — 参考资料 (含 cangjie-corpus 语料库)
