# build_in_cangjie 工作流手册 — 管线执行规范

> **目标**: 确保每次构建都严格遵循 11 步构建管线  
> **铁律**: `cjc-run.py build` 是唯一的构建入口

---

## 0. 基本认知

`cjc-run.py build` 会自动执行 **全部 11 个步骤**（含 Step 2.5），并输出每一步的状态。  
直接执行 `cjpm build` **跳过了一半以上的关键步骤**，属于严重违规。

```
cjc-run.py build <project>    → 执行所有步骤 ✓
              └── Step 1   (项目注册+源码获取+备份+补丁自动应用+Skills注入)
              └── Step 2   (依赖解析)
              └── Step 2.5 (预扫描)
              └── Step 3   (环境配置)
              └── Step 4   (cjpm build + engine v2 RAG兜底)
              └── Step 5   (cjpm test)
              └── Step 6   (cjfmt + cjlint)
              └── Step 7   (cjcov)
              └── Step 8   (打包归档)
              └── Step 9   (部署验证: 解压+产物检查)
              └── Step 10  (6步收尾: 补丁生成+门禁+知识缺口+摘要+定稿)
              
cjpm build                   → 只执行了 Step 4  ❌
```

### Step 1 自动补丁应用

构建前自动检测 `archives/{project}/{version}/patches/` 目录，如有 `.patch` 文件则自动应用。
这是构建跨平台修复的关键步骤，确保历史修正在下一次构建时自动生效。

```
Step 1 执行流程:
  1a. 源码获取 (git clone / pull)
  1b. 备份源码 (为后续补丁生成保留基线)
  1c. 检测并自动应用历史补丁 ← 新增!
  1d. 注入 CangjieSkills 上下文
```

---

## 1. 标准工作流（新手必读）

### 步骤 A: 注册项目

```bash
# 仅首次需要
python3 cjc-run.py init m/markdown4cj 1.0.0
```

输出：
```
  ✅ 项目注册完成
  项目路径: archives/m/markdown4cj
```

### 步骤 B: 将源码放入 src 目录

```bash
mkdir -p archives/m/markdown4cj/1.0.0/src/markdown4cj-parser/src
# ... 创建或复制 .cj 源文件到此
```

### 步骤 C: 执行完整管线

```bash
# 一次性执行全部 10 步
python3 cjc-run.py build m/markdown4cj 1.0.0
```

### 步骤 D: 从中断恢复

```bash
# 如果 Step 4 失败，修复后从 Step 4 继续
python3 cjc-run.py build m/markdown4cj --resume-from=Step2
```

### 步骤 E: 质量门禁验证

```bash
# 任何时候都可以单独验证
python3 cjc-run.py verify-build m/markdown4cj
```

---

## 2. 禁止的操作（铁律）

| 禁止行为 | 正确方式 |
|---------|---------|
| `cjpm build` | `cjc-run.py build <project>` |
| 手动复制 AAR/.cjo 到 packaging/ | `cjc-run.py package <project>` |
| 手动创建 notes.md | `cjc-run.py finish <project>` 自动生成 |
| 手动声明 G0-G4 通过 | `cjc-run.py verify-build <project>` 自动验证 |
| 跳过 Step 2.5 | `cjc-run.py pre-scan <project>` 自动执行 |
| 跳过 Step 5 (测试) | `cjc-run.py test <project>` |

---

## 3. 子Agent协作工作流 (v2)

适用于主Agent委派多个子Agent并行编译的场景。

### 流程

```
主Agent
  │
  ├─ Step 1: agent spawn <project> [version]
  │   └─ 生成子Agent上下文（SKILL铁律 + CangjieSkills动态技能 + G0-G5）
  │
  ├─ Step 2: agent dispatch <proj1> [proj2...]
  │   ├─ 子Agent 1: build → verify → report  ✅
  │   ├─ 子Agent 2: build → verify → report  ❌ (G5 fail)
  │   └─ 子Agent N: build → verify → report  ✅
  │
  ├─ Step 3: agent collect [task-id...]
  │   ├─ 汇总 G0-G5 全部结果
  │   ├─ 生成质量汇总报告表
  │   └─ 不合格项目自动标记打回
  │
  └─ Step 4: 打回重做 (verify-build --rework=N)
      ├─ 失败 → 注入 notes.md 打回记录
      ├─ 重跑 build 管线
      └─ 重试达上限 → HANDOFF 到主Agent裁决
```

### 子Agent上下文内容

每次 `agent spawn` 生成的上下文包含：

| 内容 | 来源 | 说明 |
|------|------|------|
| 6 条铁律 | SKILL.md §1 | R1/R2/R3/R8/R10/R15 |
| G0-G5 门禁要求 | SKILL.md §4 | 质量检查标准 |
| CangjieSkills | skills_manager.py | 按项目名+任务类型动态解析 |
| 构建步骤 | BUILD_STEPS | 11 步管线命令 |
| 完成协议 | agent_runner.py | 子Agent完成后必须 report |

### 质量检查与打回

```bash
# 子Agent完成编译后上报结构化结果
python3 cjc-run.py agent report m/markdown4cj 1.0.0

# 主Agent汇总检查
python3 cjc-run.py agent collect

# 输出示例:
#  | 项目           | 版本  | G0 | G1 | G2 | G3 | G4 | G5 | 总评 |
#  |---------------|------|:--:|:--:|:--:|:--:|:--:|:--:|:----:|
#  | m/markdown4cj | 1.0.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
#  | s/string-utils| 0.1.0 | ✅ | ✅ | ✅ | ⬚ | ✅ | ❌ | ❌ |
#  ❌ 自动打回: G5功能完备性不达标 (<50%)
```

打回规则：
- **G0/G1/G2/G4 fail** → 必须打回
- **G5 fail (完成率<50%)** → 必须打回
- **G3 pending** → 不阻塞，标注平台限制

---

## 4. 自检清单

每次提交前，运行：

```bash
python3 cjc-run.py workflow-check m/markdown4cj
```

输出示例：
```
  W1: 源码最新?          ✅
  W2: PR 原子性?        ✅ (feat/markdown4cj-1.0.0)
  W3: 本地验证?          ✅ (G0-G5 passed)
  W4: 知识图谱完整?      ✅ (274 KV⇔MD 全部配套)
  W5: 打回协议?          ✅ (无重做记录)
```

### W5 打回重做协议检查

`workflow-check` 新增 W5 检查，确保打回流程可追溯：

1. 检查 manifest 中 `rework_count` 与 `rework_history` 一致性
2. 检查 notes.md 是否包含「打回记录」标记
3. 检查最近一次质量门禁是否全部通过
4. 重做后门禁仍不通过 → 上报主Agent裁决

---

## 5. 常见问题

### Q: 为什么要先 init 注册才能 build？
A: `cjc-run.py` 需要从注册信息中知道项目的路径、版本号、仓库地址等，  
    才能正确执行打包、归档、质量门禁等后续步骤。

### Q: 我想调试编译错误怎么办？
A: 先用 `cjc-run.py build <project>` 执行管线，  
    Step 4 失败后会输出 HANDOFF 块，显示错误信息。  
    修复后使用 `--resume-from=Step4` 恢复。

### Q: 可以只为测试编译不执行全部步骤吗？
A: 可以，但必须显式声明：
    ```
    # 仅为测试编译，不触发打包/归档
    cjc-run.py build <project> --dry-run
    ```
    正式提交前必须执行完整管线。
