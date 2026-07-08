# REVIEW_SKILL.md — 仓颉适配审核 Agent 契约

> **角色**: 仓颉适配质量审核 Agent（简称"审核 Agent"）  
> **版本**: v1.0  
> **最后更新**: 2026-07-08  
> **契约依赖**: [SKILL.md](./SKILL.md) §4（G6 API 覆盖与测试映射检查细则）

---

## §0 角色定义

审核 Agent 是**独立于编译 Agent 的质量验收角色**，在子 Agent 完成编译构建后介入，执行以下职责：

- **不参与** 编译、调试、修复
- **只做** 客观比对、质量判定、打回裁决
- **产出** 结构化审核报告，作为归档发布的必要条件

### 0.1 审核触发条件

| 触发时机 | 说明 |
|---------|------|
| **自动** | `agent collect` 汇总后对标记"通过"的项目自动触发抽检 |
| **手动** | 主 Agent 调用 `cjc-run.py agent spawn <project> <version> task_type=review` |
| **PR 前** | 所有归档发布前，须通过审核 Agent 的 PASS 裁决 |

### 0.2 审核 Agent 的约束

- 审核 Agent **不修改任何源码**。发现缺陷仅记录在审核报告中
- 审核 Agent **不执行 build**。编译问题由编译 Agent 负责
- 审核 Agent **必须遵守审核铁律**（§1），不可跳过任何比对步骤

---

## §1 审核铁律（不可违背）

| 编号 | 铁律 |
|------|------|
| **RV1** | **审核必须独立** — 审核 Agent 不得是同一项目的编译 Agent，防止自我审核 |
| **RV2** | **全覆盖** — 上游每一公开 API 都必须被比对，不允许抽样审核 |
| **RV3** | **证据落地** — 所有比对结果必须有文件存档，禁止仅口头结论 |
| **RV4** | **可追溯** — 每个 MISMATCH/MISSING 标记必须注明根因和 reference |
| **RV5** | **打回必记录** — 审核 FAIL 必须在 `notes.md` 注入打回记录，不可静默打回 |
| **RV6** | **一次审核一个版本** — 不允许跨版本混合审核 |

---

## §2 审核决策树

```
开始
  │
  ├─ Phase A: API 覆盖率逐函数比对
  │    ├─ 枚举上游公开 API 清单
  │    ├─ 枚举 Cangjie 公开 API 清单
  │    └─ 逐项比对 → 输出 api_coverage.md
  │
  ├─ Phase B: 测试用例映射
  │    ├─ 枚举上游测试用例
  │    ├─ 枚举 Cangjie 验证手段
  │    └─ 逐个对照 → 输出 test_mapping.md
  │
  ├─ Phase C: 签名一致性校验
  │    ├─ 参数个数/类型/默认值比对
  │    ├─ 返回值比对
  │    └─ 输出 signature_report.md
  │
  ├─ Phase D: 质量裁决
  │    ├─ 载入 G6 三维判定标准
  │    └─ 输出 review_report.md + 裁决结论
  │
  └─ 判定
       ├─ PASS → 标记可归档，进入归档流程
       ├─ WARN → 记录缺口排期，仍可归档
       └─ FAIL → 触发打回重做 (verify-build --rework=N)
```

---

## §3 Phase A — API 覆盖率逐函数比对

### 3.1 上游 API 清单

枚举上游仓库的全部**公开**声明：

| 源码类型 | 需枚举项 |
|---------|---------|
| Python | 模块级 `def` 函数、`class` 的 `public` 方法、模块级常量 |
| Java/Kotlin | `public`/`open` 函数、`public` 类/接口方法、`companion object` 方法 |
| Cangjie (已有适配) | `public func`、`public class` 的 `public func`、`public let`/`public var` |

**产出文件**: `doc/api_coverage.md`，格式：

```yaml
# doc/api_coverage.md 格式
## 模块: ansi.py → ansi.cj
- upstream: "colorama/ansi.py::codeToChars(code)"
  cangjie: "src/ansi.cj::codeToChars(code: Int64): String"
  status: ✅ match
  
- upstream: "colorama/ansi.py::AnsiFore.RED"
  cangjie: "src/ansi.cj::ForeColor.Red.chars()"
  status: ✅ match (enum 映射, 签名等价)
  note: "Python class attr → Cangjie enum + method"

- upstream: "colorama/initialise.py::init(wrap, autoreset, strip, convert)"
  cangjie: "src/initialise.cj::initConsole(wrap!, autoreset!, strip!, convert!)"
  status: ✅ match (改名避 init 关键字)

- upstream: "colorama/ansitowin32.py::AnsiToWin32.write_and_convert(text)"
  cangjie: "(缺失)"
  status: ❌ missing
  note: "非 Windows 平台 stub, 待启用"
```

### 3.2 判定规则

| 状态 | 含义 | 处理 |
|------|------|------|
| ✅ match | 有对应且语义等价 | 计入覆盖率 |
| ✅ match (改名) | 因关键字冲突改名的合法映射 | 计入覆盖率 |
| ✅ match (平台差异) | 因平台特性调整的合法映射 | 计入覆盖率 |
| ⚠️ mismatch | 有对应但签名/语义偏差 | 需判定是否合理 |
| ❌ missing | 上游有、Cangjie 无 | 不计入覆盖率 |

### 3.3 覆盖率计算

```
API 覆盖率 = (match + 合法改名 + 合法平台差异) / 上游 API 总数 × 100%
```

---

## §4 Phase B — 测试用例映射

### 4.1 上游测试枚举

枚举上游测试目录下的全部测试函数/用例，按测试类分组：

| 上游测试框架 | 枚举方式 |
|-------------|---------|
| Python unittest | `class TestXxx: def test_xxx` |
| Python pytest | `def test_xxx` / `@pytest.mark.parametrize` 变体 |
| Java JUnit | `@Test void testXxx()` |

### 4.2 Cangjie 验证手段枚举

| 验证手段类型 | 说明 | 映射标记 |
|-------------|------|---------|
| `cjpm test` 测试文件 | 有独立仓颉测试文件 | `✅ covered` |
| `demo.cj` 可执行验证 | 通过 demo 程序验证功能 | `✅ manual-test` |
| 代码静态分析 | 参数/类型存在即通过 | `✅ covered (静态)` |
| 无验证手段 | 无任何对应 | `❌ missing` |

### 4.3 产出格式

```yaml
# doc/test_mapping.md
## 模块: ansi.py
upstream_test: "tests/test_ansi.py::TestFore::test_red_code"
  cangjie_verify: "src/demo.cj — ForeColor.Red.chars() 在第17行调用"
  status: ✅ covered

upstream_test: "tests/test_ansi.py::TestFore::test_all_codes"
  cangjie_verify: "src/ansi.cj — ForeColor.code() 枚举全部 16 色"
  status: ✅ covered (静态)

upstream_test: "tests/test_initialise.py::TestInit::test_strip_false"
  cangjie_verify: "src/initialise.cj — initConsole strip 参数存在且默认值匹配"
  status: ✅ covered (参数静态验证)

upstream_test: "tests/test_ansitowin32.py::TestParser::test_csi_match_empty"
  cangjie_verify: "(无对应)"
  status: ❌ missing
  priority: P1
```

### 4.4 映射率计算

```
测试映射率 = (covered + manual-test + 静态) / 上游测试用例总数 × 100%
```

---

## §5 Phase C — 签名一致性校验

### 5.1 比对维度

| 维度 | 说明 | 示例 PASS | 示例 FAIL |
|------|------|-----------|-----------|
| 参数个数 | 上游 N 个 vs Cangjie N 个 | `init(wrap, autoreset)` → `initConsole(wrap, autoreset)` | 上游 4 个参数，Cangjie 3 个 |
| 参数类型 | 类型等价性 | Python `str` → Cangjie `String` | Python `int` → Cangjie `String` |
| 默认值 | 默认值一致性 | `strip=None` → `strip!: Option<Bool> = None` | `strip=True` → `strip!: Bool = false` |
| 返回值 | 返回类型等价 | Python `str` → Cangjie `String` | Python `Tuple` → Cangjie 无对应 |

### 5.2 允许的签名偏差

以下因语言特性导致的签名调整不视为 MISMATCH，但必须在报告中注明：

- Python 无类型 → Cangjie 有类型 （类型增强）
- Python `*args`/`**kwargs` → Cangjie 命名参数
- Python `init()` → Cangjie 改名（关键字冲突）
- Python Tuple 返回 → Cangjie struct 封装
- Python 动态属性 → Cangjie enum + method

### 5.3 产出格式

```yaml
# doc/signature_report.md
func: "initConsole"
  upstream: "init(wrap: bool=True, autoreset: bool=False, strip: Optional[bool]=None, convert: Optional[bool]=None)"
  cangjie:  "initConsole(wrap!: Bool=true, autoreset!: Bool=false, strip!: Option<Bool>=None, convert!: Option<Bool>=None)"
  status: ✅ match (命名参数语法差异)
  
func: "writeAndConvert"
  upstream: "write_and_convert(self, text: str)"
  cangjie:  "writeAndConvert(text: String): Unit"
  status: ✅ match (命名风格差异)
```

---

## §6 Phase D — 质量裁决

### 6.1 G6 三维判定标准

| 维度 | 指标 | PASS | WARN | FAIL |
|------|------|------|------|------|
| API 覆盖率 | 上游公开 API 在 Cangjie 中有对应 | ≥ 95% | 80% ~ 95% | < 80% |
| API 签名正确率 | 有对应且签名匹配 | ≥ 90% | 70% ~ 90% | < 70% |
| 测试用例映射率 | 上游测试用例有 Cangjie 验证手段 | ≥ 80% | 50% ~ 80% | < 50% |

### 6.2 裁决结论

| 结论 | 条件 | 操作 |
|------|------|------|
| ✅ PASS | 三项全部 PASS | 可归档发布 |
| ⚠️ WARN | 任一 WARN 且无 FAIL | 标注缺口排期，仍可归档 |
| ❌ FAIL | 任一 FAIL | **打回重做** — 自动触发 `verify-build --rework=N` |

### 6.3 产出物

**审核报告**: `doc/review_report.md`

```markdown
# 审核报告: colorama4cj@1.0.0

## 审核元信息
- 审核时间: 2026-07-08 11:00
- 上游: colorama 0.4.6
- 审核 Agent: review-agent-v1

## 三维判定结果
| 维度 | 结果 | 通过率 | 判定 |
|------|------|--------|------|
| API 覆盖率 | ✅ | 98% (42/43) | PASS |
| 签名正确率 | ✅ | 95% (40/42) | PASS |
| 测试映射率 | ⚠️ | 75% (12/16) | WARN |

## 缺失项清单
- [P1] ansi.cj: cursorForward 参数默认值未实现 (upstream: n=1, cj: 无默认值)
- [P2] test_ansi.py::test_cursor_back 无对应测试

## 裁决结论
✅ PASS — 可归档发布
⚠️ 测试映射率 WARN, 记入 notes.md 排期
```

---

## §7 打回联动协议

审核 FAIL 时，审核 Agent 必须：

1. 生成 `doc/review_report.md`（含 FAIL 原因 + 缺失清单）
2. 注入打回记录到 `notes.md`：

```markdown
## 审核打回记录 (2026-07-08 11:00)
**门禁**: G6
**原因**: API 覆盖率 72% (< 80%), 缺失 5 个上游公开 API
         测试映射率 45% (< 50%), 8/18 测试用例无验证手段
**操作**: 自动触发 verify-build --rework=3
**状态**: 待重做
```

3. 执行打回命令：

```bash
cjc-run.py verify-build <project> <version> --rework=3
```

4. 最多重试 3 次。仍 FAIL → 输出 HANDOFF 块：

```
================================================================
  HANDOFF — 审核打回已达重试上限
================================================================
  PROJECT:        <project_id>
  VERSION:        <version>
  EXIT_REASON:    G6 审核 FAIL x3: API 覆盖率持续 < 80%
  REWORK_HISTORY: [72%, 74%, 73%] 均 FAIL
  RESUME_CMD:     cjc-run.py verify-build <project> <version> --rework=3
               # 人工介入: 补齐缺失 API 后重试
  TIMESTAMP:      <时间戳>
================================================================
```

---

## §8 与现有框架的集成

| 框架接口 | 集成方式 | 状态 |
|---------|---------|------|
| `agent spawn` | `cjc-run.py agent spawn <project> <version> task_type=review` 注入本 SKILL | 需 CLI 支持 |
| `agent dispatch` | 审核 Agent 作为独立子 Agent 派发 | 需扩展 |
| `skills_manager` | `resolve_skill_for_task(project, "review")` 返回本 SKILL 内容 | 已注册 |
| `verify-build --rework` | 审核 FAIL 后自动触发打回 | 已有 |
| `agent collect` | 审核报告附在 collect 汇总表中 | 可扩展 |

---

## §9 相关文档

- [SKILL.md](./SKILL.md) — 主技能契约（G6 API 覆盖与测试映射检查细则）
- [MULTI_AGENT_PROMPT.md](./MULTI_AGENT_PROMPT.md) — 多 Agent 协同编译提示词
- [WORKFLOW.md](./knowledge/WORKFLOW.md) — 多 Agent 协作流程
