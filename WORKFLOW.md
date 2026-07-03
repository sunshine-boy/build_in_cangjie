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

## 3. 自检清单

每次提交前，运行：

```bash
python3 cjc-run.py workflow-check m/markdown4cj
```

输出示例：
```
  W1: 源码最新?          ✅
  W2: 完整构建?          ✅ (10 steps completed)
  W3: 本地验证?          ✅ (G0-G4 passed)
  W4: 知识图谱完整?      ⚠️ (7 entries in draft, 0 published)
```

---

## 4. 常见问题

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
