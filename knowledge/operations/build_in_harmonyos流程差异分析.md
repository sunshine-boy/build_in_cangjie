# build_in_cangjie vs build_in_harmonyos — 工作流差异分析

> **日期**: 2026-07-03 | **版本**: build_in_cangjie v1.0

---

## 一、管线步骤对照

| # | build_in_harmonyos | 步骤数 | build_in_cangjie | 差异判定 |
|:--:|------|:--:|------|:--:|
| 1 | 查注册表→下载→解压 | 1 | 项目注册+源码获取+备份+Skills注入 | ✅ 增强 |
| 2 | **应用历史补丁** | 1 | ❌ (独立命令 `refresh-patch`) | 🔴 未集成 |
| 2.5 | 预编译风险扫描 | 1 | 预构建风险扫描 (8规则+RAG) | ✅ 对等 |
| 3 | `./configure` | 1 | 环境配置 (平台检测+CC/CXX建议) | ✅ 适配 |
| 4 | `make -j1` | 1 | `cjpm build --clean` + engine v2 | ✅ 增强 |
| 5 | `make install DESTDIR` | 1 | `cjpm test` | ✅ 适配 |
| 6 | 安全弹窗测试 | 1 | — | ✅ N/A (C不需要) |
| 7 | `make check` | 1 | `cjfmt + cjlint` 检查 | ✅ 适配 |
| 8 | **Staging 验证** | 1 | ❌ | 🟡 未实现 |
| 9 | **9步打包管线** (RPATH/Strip/签名) | 1 | `package_builder` (简化版) | 🟡 子流程缩减 |
| 10 | `make install` 模拟安装 | 1 | 部署验证 (检查打包产物) | 🟡 缩水 |
| 11 | **用户验证** (--version+功能测试) | 1 | ❌ | 🔴 缺失 |
| 12-13 | 收尾 (G0-G4) | 2 | 收尾 (6步: 补丁+关闭+门禁+缺口+摘要+定稿) | ✅ 增强 |

---

## 二、🔴 流程缺失项 (3项)

### 1. 历史补丁自动应用 — 未集成到主管线

build_in_harmonyos 的 Step 2 在构建前**自动应用历史补丁**；build_in_cangjie 的补丁管线已实现 (`patch_pipeline.py`) 但**仅在第10步收尾时生成补丁**，没有在主管线前自动应用。

```bash
# 当前: 补丁只在收尾步骤被动生成
finish.py: [1/6] refresh-patch --auto

# 缺失: 构建前自动应用历史补丁
# Step 2 应该在 cjpm build 之前 apply 已有补丁
```

**影响**: 修复过的跨平台问题下次构建时需要手动处理。

### 2. 用户验证 — 无 runtime 验证步骤

build_in_harmonyos Step 11 执行 `{binary} --version` + 功能测试；build_in_cangjie Step 9 只检查打包目录是否存在 `.tar.gz`，不实际解压运行。

```python
# 当前 driver.py Step 9:
if os.path.exists(packaging_dir):     # ← 仅检查文件存在
    print_status("部署验证: 请手动解压并测试运行")

# 缺失: 解压 → 运行 --version → 功能冒烟测试
```

**影响**: 打包产物可能能在目标平台解压但无法运行。

### 3. Staging 验证 — 无中间验证阶段

build_in_harmonyos 有一个独立的 Staging 验证步骤确保 `make install` 之前产物正确；build_in_cangjie 没有对应步骤。

---

## 三、🟡 子流程缩减 (2项)

### 1. 打包管线 — 从 9步 缩减到简化版

build_in_harmonyos Step 9 包含完整的 **9步打包子管线** (RPATH/Strip/签名)；build_in_cangjie 的 `package_builder.py` 只做 `tar.gz` 归档：

```python
# 当前: 简化打包
tar_name = f"{project_id.replace('/', '_')}-{version}-cangjie.tar.gz"
# 缺失: Strip (减小体积), RPATH fix, 代码签名, checksum 生成
```

### 2. 部署验证 — 从模拟安装缩减到目录检查

build_in_harmonyos 模拟完整的 `make install` 流程；build_in_cangjie 没有解压和运行验证。

---

## 四、✅ 增强项 (5项)

| 增强 | 实现 | harmonyos 有无 |
|------|------|:---:|
| **Skills 注入** | Step 1/4 自动注入 CangjieSkills | ❌ |
| **Engine v2 RAG 兜底** | Step 4 编译失败时 CangjieCorpus 检索 | ❌ |
| **补丁管线管理** | `finish.py` 6步收尾含 auto patch | ❌ |
| **知识缺口检查** | `finish.py` [4/6] check-knowledge-gap | ❌ |
| **G0-G5 门禁** | 6门禁 (含 G5: 运行验证) | G0-G4 |

---

## 五、总体评估

```
管线完整性:  █████████████████    85%  (缺3步: 补丁应用/用户验证/Staging)
打包成熟度:  ██████████           70%  (9步子管线→简化 tar.gz)
错误处理:    ████████████████████ 100%  (engine v2 + RAG 兜底)
收尾质量:    ███████████████████  110%  (6步收尾 + G5 超越)
AI 集成:     ████████████████████ 120%  (Skills注入 + CangjieCorpus RAG)
```

### 建议优先补齐

| # | 缺失 | 实现方式 | 周期 |
|---|------|----------|:--:|
| 1 | 构建前自动应用历史补丁 | driver.py Step 1 修正: 检测 patches/ 目录并 apply | 1天 |
| 2 | 用户验证 (解压+运行 --version) | driver.py Step 9 增强: tar.gz 解压验证 | 1天 |
| 3 | 打包 Strip + SHA256 校验 | package_builder.py 增强: RPATH/Strip/checksum | 2天 |
