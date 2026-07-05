# build_in_cangjie 项目全量审查报告（第四轮）

**审查日期**: 2026-07-05 02:01
**审查版本**: v12.1+ (commit `3f5790a`)
**上轮版本**: v12.1 复审 (commit `071b791`，评分 7.9/10)
**审查范围**: 架构 / 代码 / 测试 / 安全 / 文档 / 工程化 / 可维护性 / 生态
**总体评分**: **8.2 / 10** (A，较上轮 7.9 提升 0.3 分)

---

## 一、执行摘要

明哥在上轮复审后于 commit `09ebb55`..`3f5790a` 共 14 个提交中完成了 P1/P2/P3 多轮修复。本轮全量审查确认：**测试套件 539 全绿**（较上轮 461 新增 78 用例）、**broad except 从 105 处治理至 77 处**（治理 28 处，commit 标题声明 48 处，存在偏差）、文档漂移大部分已修正（模块数 49→67、铁律 12→15 已同步）、安全侧加固到位（命令注入面、tar 路径穿越、远程分发白名单）。

### 本轮核心结论

**大幅提升项**：测试覆盖（7.0→8.0，+78 用例 +539 全绿）、文档完整性（6.5→7.5，模块数/铁律/版本号已同步）、代码质量（7.5→8.0，broad except 治理 28 处 + LLM 调用独立 + 并发写入原子化）。

**残留问题**：测试数声明"512"实际 539（README + badge + SUMMARY 未同步）、skill.yaml/SUMMARY.md 的 categories 六数字仍全错（P2-3 跨四轮未修）、SUMMARY.md 多处严重过期（"核心模块 21 个"/"G0-G4"/"10 步管线"/版本 v1.0）、19 个核心模块零测试覆盖、broad except 仍剩 77 处。

**新发现问题**：CI workflow 限定"仅 feat 分支触发"导致 fix/hotfix 分支绕过 CI 门禁；build_and_test.sh 注释仍写"460 个用例"；CHANGELOG 缺 v12.1.0 (pyproject version) 条目。

### 八维度评分对比

| 维度 | 首轮 | 复审 | 上轮 | 本轮 | 变化 | 说明 |
|------|:---:|:---:|:---:|:---:|:---:|------|
| 架构设计 | 8.5 | 9.0 | 9.0 | **9.0** | — | 三大模块拆分稳定，steps/ 子包设计精妙 |
| 代码质量 | 7.0 | 7.5 | 7.5 | **8.0** | +0.5 | broad except 治理 28 处 + llm_service 分离 + JSONL 原子化 |
| 测试覆盖 | 7.5 | 7.0 | 7.0 | **8.0** | +1.0 | 539 全绿 (+78)，但 19 模块 + steps/ 仍零覆盖 |
| 安全性 | 8.0 | 8.0 | 8.0 | **8.5** | +0.5 | 命令注入/tar 穿越/远程分发白名单全到位 |
| 文档完整性 | 7.5 | 6.5 | 6.5 | **7.5** | +1.0 | 模块数/铁律/版本已同步，categories 仍未修 |
| 工程化 | 5.5 | 8.0 | 8.0 | **8.0** | — | CI pytest gate 稳定，但 feat-only 过滤存隐患 |
| 可维护性 | 7.5 | 8.5 | 8.5 | **8.5** | — | 无变化 |
| 生态完整度 | 8.5 | 8.5 | 8.5 | **8.5** | — | 无变化 |

---

## 二、上轮残留问题验证清单

### ✅ 已修复（4 项）

| 编号 | 问题 | 修复 commit | 验证证据 |
|------|------|------------|----------|
| P2-5 | README L264 "12 条铁律" | `b227739` | L264 已为"15 条铁律 R1-R15" ✅ |
| P3-7 | README "49 个模块" | `b227739` | L161 已为"67 个 (55 主模块 + 12 steps)" ✅，L586 同步 ✅ |
| P3-1 (部分) | broad except 105 处 | `993ec63`+`30a2371`+`3f5790a` | 治理 28 处 (105→77)，commit 标题声明 48 处有偏差 |
| P3-9 | .pyc 缓存假阳性 | — | `__pycache__/` 已在 .gitignore，CI 跑 `pytest` 每次全新环境 |

### ⚠️ 部分到位（1 项）

#### P1-1: skill.yaml categories 六数字 — 跨四轮仍未修

**已修**: version `11.0.0`→`12.1.0` ✅、graph_count `274`→`273` ✅、python `>=3.9`→`>=3.12` ✅
**仍未修**: categories 六个数字三轮未动 ❌

| 类别 | skill.yaml 声明 | 实际值 (ls C*.kv 统计) | 偏差 |
|------|:---:|:---:|:---:|
| compile | 174 | **76** | +98 |
| link | 15 | **57** | -42 |
| platform | 21 | **61** | -40 |
| dependency | 16 | **29** | -13 |
| toolchain | 19 | **19** | 0 |
| runtime | 28 | **31** | -3 |

**SUMMARY.md 同样漂移**（"知识图谱分类统计"表 174/28/21/19/16/15，与 skill.yaml 错误值一致）。

### ❌ 未修复（2 项）

| 编号 | 问题 | 状态 |
|------|------|:--:|
| P2-4 | skill.yaml + pyproject.toml description "10步构建管线" (实际 11 步) | ❌ 仍在 L9/L8 |
| P3-8 | 拆分新文件零测试覆盖 (上轮 16 个，本轮扩至 19 个) | ❌ |

---

## 三、新发现问题

### P2-7: 测试数声明 "512" 实际 539（文档漂移复发）

本轮测试套件实际 **539 passed in 12.45s**（32 文件），但多处仍写 512：

| 位置 | 声明 | 实际 |
|------|:---:|:---:|
| README L11 (badge) | "tests-512_passed" | 539 |
| README L79 (核心能力图) | "pytest: 512 用例 / 29 文件 / 12s" | 539 用例 / 32 文件 |
| README L214 (工程架构) | "29 文件 / 512 用例" | 32 / 539 |
| README L588 (项目规模) | "512 个 (29 文件, 12s)" | 539 / 32 |
| SUMMARY.md | 未提测试数 | — |

**根因**: 上轮 P2-6 修了 "460→461"，但后续新增 78 用例后未同步，且这次连"461"都没保留直接跳到旧值 512。**建议自动化脚本根治**（见改进路线图）。

### P2-8: SUMMARY.md 多处严重过期（未在本轮修复范围）

SUMMARY.md 自动生成时间停在上轮 `2026-07-04 16:52:52`，多处数据漂移：

| 字段 | SUMMARY 声明 | 实际值 |
|------|:---:|:---:|
| 版本 | v1.0 | v12.1.0 (pyproject) |
| 核心模块 | 21 个 | 67 个 (55+12) |
| 质量门禁 | G0-G4 | G0-G5 |
| 构建步骤 | 10 步管线 + 6 步收尾 | 11 步管线 + 6 步收尾 |
| 外部依赖 | 零 | pyyaml + pytest (dev) |
| engine | "engine.py 五阶段" | engine_v2.py 已为主，engine.py 应标注废弃 |
| categories | 174/28/21/19/16/15 | 76/57/61/29/19/31 |

**影响**: SUMMARY.md 是项目"统计仪表盘"，被 README 末尾链接引用，过期数据误导新贡献者。

### P2-9: build_and_test.sh 注释 "460 个用例门禁" 过期

`ci/cangjie/build_and_test.sh` L39 注释仍写 "G0: Python 测试套件 — 460 个用例门禁"，实际 539。虽不影响执行（pytest 自适应），但注释漂移让 CI 维护者误判规模。

### P2-10: CHANGELOG 缺 v12.1.0 条目

`pyproject.toml` version = "12.1.0"，但 CHANGELOG 最新条目是 "v12.1 (2026-07-04)"，无 "v12.1.0" 正式版本号条目。版本号语义不一致：pyproject 用 semver (12.1.0)，CHANGELOG 用 major.minor (12.1)。

### P1-5: CI workflow 仅 feat 分支触发 — fix/hotfix 绕过门禁

`.github/workflows/ci.yml` gate job 逻辑：

```yaml
if [[ "$HEAD" == feat* ]]; then
  echo "should_run=true" >> $GITHUB_OUTPUT
else
  echo "⏭️ 非 feat 分支, 跳过 CI"
  echo "should_run=false" >> $GITHUB_OUTPUT
fi
```

**风险**: `fix/xxx`、`hotfix/xxx`、`refactor/xxx` 分支的 PR 全部跳过 pytest/lint/knowledge-check 三个门禁。上轮 P3-3 修复的"CI 不跑 pytest"问题在此条件下**对非 feat 分支仍存在**。建议改为白名单反模式（默认跑，仅 docs/chore 跳过）或扩展为 `feat*|fix*|hotfix*|refactor*`。

### P3-10: 19 个核心模块零测试覆盖（较上轮 16 个增加 3 个）

新增 `llm_service.py`（P2-9 拆分）+ 上轮 16 个未补测，共 19 个模块无独立测试文件：

| 模块 | 行数 | 测试 | 备注 |
|------|------|:---:|------|
| agent_spawn.py | ~250 | ❌ | 拆分新文件 |
| agent_collect.py | ~280 | ❌ | 拆分新文件 |
| dispatch_executor.py | ~200 | ❌ | 拆分新文件 |
| dispatch_report.py | ~240 | ❌ | 拆分新文件 |
| kg_index.py | ~30 | ❌ | 拆分新文件 |
| llm_service.py | ~150 | ❌ | 本轮新增分离 |
| skills_manager.py | 489 | ❌ | 大文件无测 |
| plugin_manager.py | 427 | ❌ | 大文件无测 |
| auto_learn.py | 484 | ❌ | 大文件无测 |
| root_cause.py | ~200 | ❌ | F2 核心功能 |
| rollback.py | ~150 | ❌ | F6 核心功能 |
| trace.py | ~150 | ❌ | E4 核心功能 |
| port.py | 644 | ❌ | D2 大文件 |
| live_server.py | ~200 | ❌ | SSE 服务 |
| ci_generator.py | ~200 | ❌ | CI 模板生成 |
| skill_spec.py | ~200 | ❌ | B2 技能市场 |
| agent_memory.py | ~150 | ❌ | B3 记忆持久化 |
| agent_topology.py | ~150 | ❌ | B1 拓扑视图 |
| atomcode_runner.py | ~200 | ❌ | AtomCode 集成 |
| steps/ (11 文件) | ~16000B | ❌ | 子包无集成测试 |

**影响**: 这 19 个模块中含 root_cause/rollback/port 等用户可见 CLI 功能，重构或升级时回归风险高。当前仅靠 `test_integration.py` 间接覆盖入口，内部逻辑无直接断言。

### P3-11: broad except 治理数量与 commit 声明不符

P3-1 三个 commit 标题累计声明治理 "5+35+8=48 处"，但实际 `except Exception` 从 105 降至 77，**净治理 28 处**。可能原因：部分修复是收窄（如 `except Exception` → `except (OSError, json.JSONDecodeError)`）而非删除，或部分新增代码引入了新的 broad except。建议后续 commit 精确声明"收窄 N 处 / 删除 M 处 / 新增 K 处"。

剩余 77 处分布 top5：step10_finish(5)、dashboard(5)、step1_register(4)、finish(4)、agent_runner(4)。其中 dashboard.py 5 处均为 `continue` 静默吞掉，影响 HTML 仪表盘数据完整性。

### P3-12: dashboard.py 5 处 except+continue 静默丢数据

`dashboard.py` L120/171/297 等在解析构建数据时 `except Exception: continue`，导致 HTML 仪表盘可能静默丢失部分构建记录，且无日志。建议至少 `log_json("dashboard_parse_skip", {...})` 记录跳过原因。

---

## 四、架构与代码亮点（保持优秀）

### 4.1 安全加固到位（★ 9.0）

| 防护点 | 实现 | 验证 |
|--------|------|------|
| 命令注入 | `utils.run_cmd` 用 `shlex.split`，无 `shell=True` | grep 全量确认 ✅ |
| 远程分发注入 | `_build_remote` 加 `_validate_remote_host` 白名单 + `shlex.quote` 转义 | dispatch_v2.py L340-347 ✅ |
| tar 路径穿越 | `_safe_extractall` 优先 `filter='data'`，旧版回退逐成员校验 | utils.py L20-39 ✅ |
| HTTP 中间人 | auto_fix.py 非 HTTPS 端点拒绝 | commit `105b315` ✅ |
| 并发写入竞态 | JSONL 追加用 `Lock + os.write` 原子化 | commit `cc353d5` ✅ |
| HTML XSS | dashboard.py HTML 编码加固 | commit `c190cb3` ✅ |

### 4.2 LLM 调用分离（★ 8.5，本轮新增）

`llm_service.py` 独立模块承载 LLM 调用，auto_fix.py 等通过它间接调用，便于 mock 测试（`test_auto_fix.py` 19 用例已验证）。

### 4.3 移植范式固化（★ 8.5，本轮新增）

`templates/porting/` 固化 C/C++/Rust/Go/Java → Cangjie 移植模板（commit `7a85ecd`），将经验沉淀为可复用资产。

### 4.4 测试套件规模与速度（★ 8.5）

539 用例 / 32 文件 / 12.45s，速度优秀。`test_integration.py` 34 用例覆盖端到端管线，`test_regression.py` 19 用例守护历史 bug。

---

## 五、改进路线图（本轮版）

### 短期（1 天，P2 文档同步 — 根治漂移）

1. **P2-3 (跨四轮遗留)**: skill.yaml + SUMMARY.md categories 六数字改为实际值 (76/57/61/29/19/31)
2. **P2-4 (跨轮遗留)**: skill.yaml L9 + pyproject.toml L8 description "10步"→"11步"
3. **P2-7**: README 4 处 "512 用例 / 29 文件"→"539 用例 / 32 文件" + badge
4. **P2-8**: SUMMARY.md 全量重生成（版本/模块数/门禁/步骤/categories）
5. **P2-9**: build_and_test.sh L39 注释 "460"→"539"
6. **P2-10**: CHANGELOG 补 v12.1.0 条目，统一 semver 版本号
7. **自动化根治**: 写 `scripts/sync_stats.py` 从代码实际统计模块数/测试数/KV 分类数，自动刷新 README/SUMMARY/skill.yaml/pyproject.toml，根治"文档漂移"系统性问题（上轮已建议，本轮仍未实现）

### 中期（1 周，测试补齐 + CI 修复）

8. **P1-5**: CI gate 改为白名单反模式（默认跑，仅 docs/chore 跳过），或扩展 feat|fix|hotfix|refactor
9. **P3-10**: 优先补 5 个用户可见 CLI 模块测试（root_cause/rollback/port/skills_manager/plugin_manager）
10. **P3-10**: 为 steps/ 子包补集成测试（至少 step1_register + step4_build + step10_finish）
11. **P3-12**: dashboard.py 5 处 except+continue 加 `log_json` 记录跳过原因

### 长期（架构演进）

12. **P3-11**: 后续 broad except 治理 commit 精确声明"收窄 N / 删除 M / 新增 K"
13. 剩余 77 处 broad except 继续治理，优先 dashboard/agent_runner/driver 三个核心模块
14. 建立"拆分即补测"规范：每次模块拆分 PR 必须包含新模块测试文件
15. SUMMARY.md 接入 CI 自动重生成（每次 PR 合入触发）

---

## 六、结论

**修复质量良好**：上轮 P2-5/P3-7 已修，P3-1 broad except 治理 28 处实质推进，安全侧六项加固全部到位。测试套件从 461→539 (+78) 显著增长且全绿，工程化基础稳固。

**残留问题集中在文档漂移**：skill.yaml categories 跨四轮未修是最大遗憾，SUMMARY.md 多处严重过期未纳入本轮修复范围，测试数 "512" 与实际 539 再次脱节。**根因是缺少自动化统计脚本**——上轮已建议，本轮仍未实现，导致每次新增代码后文档同步靠人工，必然漂移。

**最大风险仍是测试盲区**：19 个核心模块 + steps/ 子包零直接测试，含 root_cause/rollback/port 等用户可见功能。虽 test_integration 间接覆盖入口，但内部逻辑无断言，重构风险高。

**新发现 CI 隐患**：feat-only 过滤让 fix/hotfix 分支绕过 pytest 门禁，削弱了上轮 P3-3 修复的价值，建议优先级提到 P1。

**推荐评级**: A (8.2/10) — 修复 P2 系列文档问题 + CI 过滤 + 补 5 个核心模块测试后可达 A+ (8.5/10)

---

> 本报告由 AI 全量审查生成，基于 commit `3f5790a` 的代码静态分析 + pytest 539 全绿验证 + 文档交叉核对 + 安全边界扫描 + CI 配置审查。

---

## 附录 A：本轮审查方法

| 维度 | 方法 | 工具 |
|------|------|------|
| 测试基线 | `pytest tests/ -q --tb=no` | 539 passed in 12.45s |
| 模块统计 | `ls scripts/cjc/*.py` + `steps/*.py` | 55 + 12 = 67 |
| 测试统计 | `ls tests/test_*.py` | 32 文件 |
| KV 分类 | `ls knowledge/graph/C*.kv` + awk 范围统计 | 76/57/61/29/19/31 |
| broad except | `grep -rEn 'except Exception'` | 77 处 |
| 安全扫描 | grep shell=True/eval/pickle/extractall/verify=False | 无高危 |
| 文档漂移 | grep 数字声明 vs 实际值 | 4 类漂移 |
| CI 配置 | cat .github/workflows/ci.yml | feat-only 隐患 |
| 版本一致性 | grep 版本号跨文件 | pyproject 12.1.0 vs CHANGELOG v12.1 |

## 附录 B：跨轮问题追踪

| 编号 | 问题 | 首轮 | 复审 | 上轮 | 本轮 |
|------|------|:---:|:---:|:---:|:---:|
| P1-1 | skill.yaml categories 六数字 | ❌ | ❌ | ❌ | ❌ (跨四轮) |
| P2-4 | description "10步构建管线" | — | ❌ | ❌ | ❌ (跨三轮) |
| P3-1 | broad except 治理 | 105 | 105 | 105 | 77 (治理 28) |
| P3-8 | 拆分新文件零测试 | — | 16 | 16 | 19 (新增 llm_service) |
| P2-7 | 测试数声明过期 | 460 | 461 | 460 | 512 (实际 539) |
