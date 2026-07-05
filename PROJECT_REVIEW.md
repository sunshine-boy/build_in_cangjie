# build_in_cangjie 项目全量审查报告（第五轮）

**审查日期**: 2026-07-05 11:15
**审查版本**: v12.1.0 (commit `84b0f66`)
**上轮版本**: v12.1+ 第四轮 (commit `3f5790a`，评分 8.2/10)
**审查范围**: 架构 / 代码 / 测试 / 安全 / 文档 / 工程化 / 可维护性 / 生态
**总体评分**: **8.4 / 10** (A，较上轮 8.2 提升 0.2 分)

---

## 一、执行摘要

明哥在上轮审查后于 commit `84b0f66` 一次性根治了 P2 系列文档漂移（6 项全部到位，含跨四轮遗留的 P1-1 categories 与跨三轮遗留的 P2-4 description）。本轮全量审查确认：**测试套件 539 全绿**（12.38s，零回归）、**文档声明与实际值首次完全一致**（539 用例 / 67 模块 / 273 KV / 11 步 / G0-G5 / categories 76/57/61/29/19/31 全部对齐）、**安全侧六项加固持续有效**、**无语法错误**、**KV⇔MD 完美配对 (273/273)**。

### 本轮核心结论

**大幅提升项**：文档完整性（7.5→8.5，跨四轮 categories 漂移彻底闭合）、工程化（8.0→8.5，CHANGELOG 统一 semver + build_and_test.sh 注释同步）、可维护性（8.5→8.5，无变化但保持优秀）。

**残留问题**：CI feat-only 过滤（P1-5，fix/hotfix 分支绕过门禁）、19 个核心模块 + steps/ 子包零测试覆盖（P3-10）、broad except 仍剩 77 处（含 dashboard.py 3 处 except+continue 静默丢数据）、3 个工具函数跨模块重复定义（_compute_sha256/_ensure_dir/_format_size）。

**新发现问题**：README L61 核心能力图标题仍写 "v12.0"（实际 v12.1.0，与 pyproject.toml/CHANGELOG 不一致）；3 个工具函数在 6 处重复定义（应下沉到 utils.py）。

### 八维度评分对比

| 维度 | 首轮 | 复审 | 上轮 | 第四轮 | 本轮 | 变化 | 说明 |
|------|:---:|:---:|:---:|:---:|:---:|:---:|------|
| 架构设计 | 8.5 | 9.0 | 9.0 | 9.0 | **9.0** | — | 三大模块拆分稳定，steps/ 子包设计精妙 |
| 代码质量 | 7.0 | 7.5 | 7.5 | 8.0 | **8.0** | — | broad except 77 处 + 3 函数重复定义 |
| 测试覆盖 | 7.5 | 7.0 | 7.0 | 8.0 | **8.0** | — | 539 全绿，但 19 模块 + steps/ 仍零覆盖 |
| 安全性 | 8.0 | 8.0 | 8.0 | 8.5 | **8.5** | — | 六项加固持续有效，无新增风险 |
| 文档完整性 | 7.5 | 6.5 | 6.5 | 7.5 | **8.5** | +1.0 | categories 跨四轮闭合，文档首次全对齐 |
| 工程化 | 5.5 | 8.0 | 8.0 | 8.0 | **8.5** | +0.5 | CHANGELOG semver 统一 + CI 注释同步 |
| 可维护性 | 7.5 | 8.5 | 8.5 | 8.5 | **8.5** | — | 无变化 |
| 生态完整度 | 8.5 | 8.5 | 8.5 | 8.5 | **8.5** | — | 无变化 |

---

## 二、上轮修复验证清单

### ✅ 完全到位（6/6 — P2 系列一次性根治）

| 编号 | 问题 | 修复 commit | 验证证据 |
|------|------|------------|----------|
| P2-3 | skill.yaml + SUMMARY.md categories 六数字 | `84b0f66` | 实际值 76/57/61/29/19/31 ✅，旧值 174/15/21/16/19/28 grep 零残留 ✅ |
| P2-4 | skill.yaml + pyproject.toml description "10步" | `84b0f66` | 两处均改为 "11步构建管线" ✅ |
| P2-7 | README 4 处 "512 用例 / 29 文件" | `84b0f66` | badge L11 + L79 + L214 + L588 全部 539/32 ✅ |
| P2-8 | SUMMARY.md 全量重生成 | `84b0f66` | 版本 v12.1.0 / 67 模块 / G0-G5 / 11 步 / 8 项目 ✅ |
| P2-9 | build_and_test.sh 注释 "460 用例门禁" | `84b0f66` | L39 已为 "539 个用例门禁" ✅ |
| P2-10 | CHANGELOG 补 v12.1.0 semver 条目 | `84b0f66` | v12.1.0 (2026-07-05) 条目已加，semver 说明已注 ✅ |

**里程碑**: **跨四轮遗留的 P1-1 categories 与跨三轮遗留的 P2-4 description 在本轮彻底闭合**。文档声明与代码实际值首次实现完全一致，自首轮以来反复发作的"文档漂移"痼疾在 P2 维度根除。

### ⚠️ 跨轮未修（仍残留）

| 编号 | 问题 | 首轮 | 复审 | 上轮 | 第四轮 | 本轮 |
|------|------|:---:|:---:|:---:|:---:|:---:|
| P3-1 | broad except 治理 | 105 | 105 | 105 | 77 | **77** (停滞) |
| P3-8/10 | 拆分新文件零测试 | — | 16 | 16 | 19 | **19** (停滞) |
| P1-5 | CI feat-only 过滤 | — | — | — | 新发现 | **未修** |

---

## 三、新发现问题

### P2-11: README L61 核心能力图标题仍写 "v12.0"

```
│                    build_in_cangjie v12.0                         │
```

实际版本为 **v12.1.0**（pyproject.toml / skill.yaml / CHANGELOG 均已统一）。这是 P2-10 semver 统一修复时遗漏的一处。虽位于 ASCII 艺术框内不影响功能，但与同文件 L588 项目规模表、CHANGELOG 头部声明不一致。

**修复**: `README.md` L61 `v12.0` → `v12.1.0`。

### P3-13: 3 个工具函数跨模块重复定义（6 处副本）

| 函数 | 定义位置 | 副本数 | 风险 |
|------|----------|:---:|------|
| `_compute_sha256(filepath)` | trace.py:105 / package_builder.py:75 / patch_pipeline.py:88 | 3 | SHA256 计算逻辑分叉风险 |
| `_ensure_dir()` | kg_health.py:35 / agent_memory.py:49 | 2 | 目录创建逻辑分叉 |
| `_format_size(size)` | package_builder.py:228 / plugin_manager.py:143 | 2 | 字节格式化逻辑分叉 |

**影响**: 同一函数多副本，若一处修复 bug 另一处遗漏，会导致 SHA256 校验不一致等隐蔽问题。`_compute_sha256` 涉及打包签名安全，重复定义风险最高。

**修复建议**: 下沉到 `scripts/cjc/utils.py`，各模块改为 `from .utils import _compute_sha256, _ensure_dir, _format_size`。预计 1 小时工作量，无功能变更，纯重构。

### P3-12（重申）: dashboard.py 3 处 except+continue 静默丢数据

| 行号 | 上下文 | 影响 |
|------|--------|------|
| L119-120 | 解析构建记录 | 静默跳过，仪表盘可能缺数据 |
| L170-171 | 解析构建记录 | 同上 |
| L296-297 | 解析构建记录 | 同上 |

**未修复**：上轮已指出，本轮仍为 3 处 except+continue 无日志。建议加 `log_json("dashboard_parse_skip", {"line": N, "error": str(e)})`。

### P1-5（重申）: CI feat-only 过滤 — fix/hotfix 绕过门禁

`.github/workflows/ci.yml` gate job 仍为 `if [[ "$HEAD" == feat* ]]`，`fix/`/`hotfix/`/`refactor/` 分支 PR 全部跳过 pytest/lint/knowledge-check。

**未修复**：上轮新发现，本轮仍存在。**这是当前最高优先级风险**——上轮 P3-3 修复的"CI 不跑 pytest"对非 feat 分支仍存在。建议改为白名单反模式（默认跑，仅 docs/chore 跳过）或扩展 `feat*|fix*|hotfix*|refactor*`。

### P3-10（重申）: 19 个核心模块 + steps/ 子包零测试覆盖

| 模块类别 | 数量 | 含用户可见 CLI |
|----------|:---:|:---:|
| 拆分新模块 | 5 | agent_spawn/agent_collect/dispatch_executor/dispatch_report/kg_index |
| 大文件无测 | 5 | skills_manager(489)/plugin_manager(427)/auto_learn(484)/port(644)/corpus_rag(524) |
| CLI 功能模块 | 6 | root_cause/rollback/trace/live_server/ci_generator/skill_spec |
| Agent 相关 | 3 | agent_memory/agent_topology/atomcode_runner |
| LLM 服务 | 1 | llm_service（本轮新增分离） |
| steps/ 子包 | 11 | step1-step10 + step25 |

**未修复**：上轮 19 个，本轮仍 19 个（无新增测试文件）。含 root_cause/rollback/port 等用户可见 CLI 功能，重构回归风险高。

### P3-1（重申）: broad except 仍剩 77 处

分布 top5：step10_finish(5)、dashboard(5)、step1_register(4)、finish(4)、agent_runner(4)。第四轮治理 28 处后停滞，本轮无新增治理。

---

## 四、本轮验证通过的维度（保持优秀）

### 4.1 文档声明与实际值首次完全一致（★ 9.5）

| 维度 | 声明 | 实际 | 一致 |
|------|:---:|:---:|:---:|
| 测试用例 | 539 | 539 (pytest 实跑) | ✅ |
| 测试文件 | 32 | 32 | ✅ |
| Python 模块 | 67 (55+12) | 67 (55+12) | ✅ |
| KV 知识条目 | 273 | 273 | ✅ |
| categories compile | 76 | 76 | ✅ |
| categories link | 57 | 57 | ✅ |
| categories platform | 61 | 61 | ✅ |
| categories dependency | 29 | 29 | ✅ |
| categories toolchain | 19 | 19 | ✅ |
| categories runtime | 31 | 31 | ✅ |
| 构建步骤 | 11 步 | 11 步 | ✅ |
| 质量门禁 | G0-G5 | G0-G5 | ✅ |
| SKILL 铁律 | 15 条 | 15 条 | ✅ |
| 版本号 | 12.1.0 | 12.1.0 (pyproject) | ✅ |
| description | 11步构建管线 | 11 步 | ✅ |

**唯一残留**: README L61 核心能力图标题 "v12.0"（P2-11，不影响功能）。

### 4.2 安全侧六项加固持续有效（★ 9.0）

| 防护点 | 验证 | 状态 |
|--------|------|:---:|
| 命令注入 | `run_cmd` 用 shlex.split，无 shell=True | ✅ |
| 远程分发注入 | `_build_remote` 白名单 + shlex.quote | ✅ |
| tar 路径穿越 | `_safe_extractall` filter='data' | ✅ |
| HTTP 工具统一 | urllib 调用集中在 utils.py + llm_service.py | ✅ |
| 并发写入竞态 | JSONL Lock + os.write 原子化 | ✅ |
| HTML XSS | dashboard.py HTML 编码加固 | ✅ |

**无新增安全风险**：扫描 shell=True/os.system/eval/pickle.load/verify=False/硬编码路径/密钥，均无命中（`do_verify=False` 是 dispatch_v2 变量名，非 SSL 关闭）。

### 4.3 工程化基础（★ 8.5）

- **CI pytest gate** 稳定（539 用例门禁）
- **pyproject.toml** 完整（requires-python>=3.12，dev 依赖 pytest/pyyaml）
- **CHANGELOG semver 统一**（v12.1.0 条目 + 历史对应说明）
- **.gitignore** 完整（__pycache__/.pyc/.DS_Store/.pytest_cache）
- **语法零错误**（ast.parse 全量 67 文件通过）
- **KV⇔MD 完美配对**（273/273，0 孤儿）

### 4.4 测试套件（★ 8.0）

539 用例 / 32 文件 / 12.38s，速度优秀。零回归（与上轮 539 一致）。`test_integration.py` 34 用例端到端覆盖，`test_regression.py` 19 用例守护历史 bug。

---

## 五、改进路线图（本轮版）

### 短期（1 天，P2 收尾 + CI 修复）

1. **P2-11**: README L61 `v12.0` → `v12.1.0`（1 行修复，P2-10 遗漏项）
2. **P1-5（最高优先级）**: CI gate 改为白名单反模式或扩展 `feat*|fix*|hotfix*|refactor*`，闭合 fix/hotfix 绕过门禁风险
3. **P3-12**: dashboard.py 3 处 except+continue 加 `log_json` 记录跳过原因

### 中期（1 周，代码质量 + 测试补齐）

4. **P3-13**: 3 个工具函数下沉 utils.py，消除 6 处重复定义（_compute_sha256 涉及签名安全，优先）
5. **P3-10**: 优先补 5 个用户可见 CLI 模块测试（root_cause/rollback/port/skills_manager/plugin_manager）
6. **P3-10**: 为 steps/ 子包补集成测试（至少 step1_register + step4_build + step10_finish）
7. **P3-1**: 继续治理剩余 77 处 broad except，优先 dashboard/agent_runner/driver 三个核心模块

### 长期（架构演进 + 自动化）

8. **自动化根治文档漂移**: 写 `scripts/sync_stats.py` 从代码实际统计模块数/测试数/KV 分类数，自动刷新 README/SUMMARY/skill.yaml，接入 CI 每次合入触发（上轮已建议两轮，仍未实现，但本轮 P2 已手动对齐，紧迫性下降）
9. 建立"拆分即补测"规范：每次模块拆分 PR 必须包含新模块测试文件
10. SUMMARY.md 接入 CI 自动重生成

---

## 六、结论

**修复质量优秀**：上轮 P2 系列 6 项一次性根治，跨四轮的 categories 漂移与跨三轮的 description 漂移彻底闭合，文档声明与代码实际值首次实现完全一致。这是项目自首轮审查以来文档维度的历史最佳状态。

**测试基线稳固**：539 用例全绿，12.38s，零回归。安全侧六项加固持续有效，无新增风险。工程化基础（CI gate / pyproject / CHANGELOG semver / .gitignore）完整。

**残留风险集中在测试盲区与 CI 过滤**：19 个核心模块 + steps/ 子包零直接测试是最大隐患（含 root_cause/rollback/port 用户可见功能）；CI feat-only 过滤让 fix/hotfix 分支绕过 pytest 门禁，削弱了 CI gate 的实际保护范围。这两个问题需在中期路线图中优先处理。

**新发现 P3-13 函数重复定义**：_compute_sha256 等 3 个函数跨 6 处重复，涉及打包签名安全，建议下沉 utils.py 统一实现。

**推荐评级**: A (8.4/10) — 修复 P2-11 + P1-5（CI 过滤）后可达 A (8.6/10)；补 5 个核心模块测试 + 治理函数重复后可达 A+ (8.8/10)

---

> 本报告由 AI 全量审查生成，基于 commit `84b0f66` 的代码静态分析 + pytest 539 全绿验证 + 文档交叉核对 + 安全边界扫描 + CI 配置审查 + 重复定义检测 + KV⇔MD 配对验证。

---

## 附录 A：本轮审查方法

| 维度 | 方法 | 结果 |
|------|------|------|
| 测试基线 | `pytest tests/ -q --tb=no` | 539 passed in 12.38s |
| 模块统计 | `ls scripts/cjc/*.py` + `steps/*.py` | 55 + 12 = 67 |
| 测试统计 | `ls tests/test_*.py` | 32 文件 |
| KV 分类 | `ls C*.kv` + awk 范围统计 | 76/57/61/29/19/31 |
| broad except | `grep -rEn 'except Exception'` | 77 处 |
| 安全扫描 | grep shell=True/eval/pickle/extractall/verify=False | 无高危 |
| 文档一致性 | grep 数字声明 vs 实际值 | 15/16 对齐（仅 P2-11 残留） |
| 语法检查 | ast.parse 全量 67 文件 | 0 错误 |
| 重复定义 | grep `^def ` + uniq -d | 3 函数 6 处重复 |
| KV⇔MD 配对 | 集合差运算 | 273/273 完美配对 |
| CI 配置 | cat .github/workflows/ci.yml | feat-only 隐患 |
| 版本一致性 | grep 版本号跨文件 | pyproject/skill/CHANGELOG 一致，README L61 残留 |

## 附录 B：跨轮问题追踪（五轮累计）

| 编号 | 问题 | 首轮 | 复审 | 上轮 | 第四轮 | 本轮 |
|------|------|:---:|:---:|:---:|:---:|:---:|
| P1-1/P2-3 | skill.yaml categories 六数字 | ❌ | ❌ | ❌ | ❌ | ✅ **闭合** |
| P2-4 | description "10步构建管线" | — | ❌ | ❌ | ❌ | ✅ **闭合** |
| P2-7 | 测试数声明过期 | 460 | 461 | 460 | 512 | ✅ **闭合 (539)** |
| P2-8 | SUMMARY.md 过期 | — | — | — | ❌ | ✅ **闭合** |
| P2-11 | README L61 v12.0 | — | — | — | — | ❌ (新发现) |
| P3-1 | broad except 治理 | 105 | 105 | 105 | 77 | 77 (停滞) |
| P3-8/10 | 拆分新文件零测试 | — | 16 | 16 | 19 | 19 (停滞) |
| P1-5 | CI feat-only 过滤 | — | — | — | ❌ | ❌ (未修) |
| P3-13 | 函数重复定义 | — | — | — | — | ❌ (新发现) |
| P3-12 | dashboard except+continue 静默 | — | — | — | ❌ | ❌ (未修) |

## 附录 C：评分历史曲线

| 轮次 | 评分 | 主要变化 |
|------|:---:|------|
| 首轮 | 7.4 | 基线建立 |
| 复审 | 7.9 | +0.5，工程化大幅提升 |
| 上轮 | 7.9 | 持平，代码清理 |
| 第四轮 | 8.2 | +0.3，broad except 治理 + 安全加固 |
| **本轮** | **8.4** | **+0.2，P2 文档漂移根治，文档首次全对齐** |
