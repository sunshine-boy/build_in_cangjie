# CHANGELOG

> 版本号遵循 semver，与 `pyproject.toml` 一致。下文 v12.1.x 对应历史 v12.1 细分。

## v12.2.0 (2026-07-09) — 全流程自动化: P0-P3 19项 + 126测试 + 45 CLI 命令

### 全流程自动化基建
- **P0**: cj-pkgs 自动 git push、release.yml 推送 CI、CI 多平台测试矩阵 (macOS/Windows)、43 个关键模块测试
- **P1**: 版本号单源管理 (VERSION + bump 命令)、CHANGELOG 自动生成 (git log)、archives TTL 清理、Docker 自动构建、知识图谱同步
- **P2**: dispatch CI workflow、Agent collect 集成 Step10、Bandit 安全扫描、live_server systemd/launchd 自启动、init --check-env 依赖检查
- **P3**: port TODO 追踪 (PORT_TRACKER.md)、SBOM 聚合 (collect/summary/list)、编辑追踪 git diff、kg-cluster auto 跨项目迁移

### 新 CLI 命令 (37→45)
- **version**: bump/set/show — 单源版本管理
- **changelog**: generate/show — git log → CHANGELOG 自动生成
- **archives**: cleanup/status — TTL 清理
- **kg-sync**: status/push/pull/stats — 知识图谱同步
- **sbom**: collect/summary/list — SBOM 聚合
- **cj-pkgs**: list/install/git-push/push/pull/exists — 预编译包管理

### 模块测试补齐 (缺测 30→6)
- **cache.py**: +9 用例, 覆盖步骤级增量哈希/源码缓存
- **package_builder.py**: +3 用例, 覆盖 build_package 主流程
- **atomgit_api.py**: +2 用例, 覆盖 git 操作
- **port_analysis/codegen/skeleton**: +8 用例, 覆盖 import/package/代码生成
- **cj_pkgs_cli.py**: +8 用例 (P0 新模块)
- **harmonyos_adapter.py**: +15 用例 (P0 新模块)
- **docgen.py**: +20 用例 (P0 新模块)
- **version_mgr.py**: +13 用例 (P1 新模块)
- **changelog_gen.py**: +18 用例 (P1 新模块)
- **archives_cleanup.py**: +10 用例 (P1 新模块)
- **kg_sync.py**: +7 用例 (P1 新模块)
- **live_server_service.py**: +5 用例 (P2 新模块)

### 文档更新
- cjc-run.py --help 补全 45 命令帮助
- README.md 新增 version/changelog/archives/kg-sync/sbom/cj-pkgs 文档
- pyproject.toml 添加 entry_points (cj-pkgs CLI)
- SUMMARY.md 自动重生成

### 变更
- 测试: 1100 → **1226 个** (+126, 0 regression), 文件 57→77
- CLI 命令: 37 → **45 个**
- CI 工作流: 2 → **4 个** (+dispatch + docker)
- 模块测试覆盖: 49% → **91.5%** (65/71)

## v12.1.6 (2026-07-06) — 残留项批次 2: L2 业务层补测 + workflow_checks 源码 bug 修复 (935→984)

### 测试盲区补齐 (缺测 14→8)
- **agent_topology.py**: +4 用例, 覆盖 _show_agent_topology (空会话/有节点/门禁条形图)
- **atomcode_runner.py**: +9 用例, 覆盖 get_skill_context (知识图谱+平台+速查表) + system_prompt + install_cmd + cmd_atomcode
- **workflow_checks.py**: +15 用例, 覆盖 W1-W5 (git_sync/pr_atomicity/ci_simulation/knowledge_integrity/run_all_checks)
- **skill_spec.py**: +11 用例, 覆盖 _find_skill_dir (直接/索引/未找到) + _cmd_skills_info + _cmd_skills_search
- **summary.py**: +5 用例, 覆盖 generate_summary (空archives/项目收录/知识图谱分类/写文件/跳dot目录)
- **ci_generator.py**: +5 用例, 覆盖 cmd_ci_init (--workflow=ci/release/all + --output=)
- 缺测模块 14→8, 测试 935→984 (+49 零回归)

### 源码 bug 修复 (workflow_checks.py)
- **check_git_sync 第 34 行 run_cmd 解包 bug**: `rc, _ = run_cmd(...)` 解包 dict 必失败
  - run_cmd 返回 dict 非元组, ValueError: too many values to unpack
  - 修复为 `remote_check = run_cmd(...); if not remote_check["success"]:`
  - 本 bug 自模块创建即存在, 从未触发因实际环境无 git fetch 路径走通, 补测时暴露

### 变更
- 测试: 935 → **984 个** (+49, 0 regression), 文件 57→63, 缺测模块 14→8
- pytest 用时 11.36s

---

## v12.1.5 (2026-07-06) — 残留项批次 1: L2 业务层补测 (883→935)

### 测试盲区补齐 (缺测 19→14)
- **runner.py**: +9 用例, 覆盖 cmd_test/cmd_lint/cmd_cov (cjpm/cjfmt/cjlint/cjcov mock)
- **parallel.py**: +12 用例, 覆盖 _get_parallel_groups (默认/env覆盖/无效回退) + execute_step_safe (成功/SystemExit/Exception) + run_parallel_group (空/多/混合)
- **dependency.py**: +7 用例, 覆盖 cmd_resolve_deps (无参/--install/无cjpm.toml/依赖满足/未解析/安装成功失败)
- **plugin_loader.py**: +8 用例, 覆盖 discover_plugins (无目录/空/跳_前缀/跳非.py/注册新步骤/加载失败/多文件)
- **topology.py**: +16 用例, 覆盖 parse_dependencies (标准/测试/FFI/空) + topology_sort (Kahn算法/循环检测) + print_dep_tree + cmd_topology
- 缺测模块 19→14 (消除五项 L2 业务层), 测试 883→935 (+52 零回归)

### 变更
- 测试: 883 → **935 个** (+52, 0 regression), 文件 52→57, 缺测模块 19→14
- pytest 用时 10.05s

---

## v12.1.4 (2026-07-06) — P3 L0 环消除 + utils 单一职责 + 核心叶模块补测 (824→883)

### 架构演进 (P3-2)
- **L0 延迟环消除**: arch-lint 由"1 违规 (L0-cycle)"变为"**0 违规, 层级依赖干净 L0→L1→L2→L3 单向**"
  - llm_service.py 函数体内 `from .utils import print_status` 触发
    llm_service→utils→io_helpers→config→llm_service 延迟环
  - inline `_warn_insecure_endpoint()` 函数 (print_status 仅 print 无依赖, 4 行 inline)
  - llm_service 不再依赖 utils, L0 延迟环边断开, import 图首次成为干净 DAG (含 L0)

### 工程化 (P3-3)
- **utils re-export 块清理**: utils.py 删纯候补 re-export 块 (io_helpers/http/cmd/security 的 16 符号)
  - 实测下游 71 处 `from .utils import` 全是 utils 真实定义的日志核心 (print_status/format_step/timestamp/log_json/print_handoff/enable_json_logging)
  - 无任何下游 import utils 的 re-export 符号, 过渡期兼容目标达成, utils 单一职责 (日志/输出)
  - arch-lint reexport_map 守 utils 不再纯候补中转 (atomic_append_jsonl 是 log_json 内部使用, 非候补)

### 测试盲区补齐 (P3-1)
- **http.py**: +10 用例, 覆盖 http_get/put/head (成功/4xx不重试/5xx重试/网络错误/UA/自定义头)
- **io_helpers.py**: +19 用例, 覆盖 _format_size (五级) + YAML/JSON/文本读写 + atomic_append_jsonl (线程安全) + 构建上下文 (JSON + 旧文本回退)
- **trace.py**: +12 用例, 覆盖 _scan_archives + trace_artifact (文件名/SHA256/大小写) + cmd_trace
- **kg_index.py**: +7 用例, 覆盖 load_index (TSV 解析 + 空/缺失/纯表头/空行/部分列) + 叶节点约束
- **agent_memory.py**: +11 用例, 覆盖 _detect_project_types + record/recall_memories + memory_stats + inject_memory
- 缺测模块 24→19 (消除 http/io_helpers/trace/kg_index/agent_memory 五项 L0-L1 核心叶模块), 测试 824→883 (+59 零回归)

### 观测层验收 (P3-4)
- EventBus 订阅骨架已由前序 commit `2c77534` 完成: dashboard/live_server 订阅, driver 发布 6 类事件
- summary 是一次性报告非实时, 订阅 EventBus 收益低且引环 (summary→event_bus→…→summary), 不强行改动

### 变更
- 测试: 824 → **883 个** (+59, 0 regression), 文件 47→52, 缺测模块 24→19
- arch-lint: 1 违规 (L0-cycle) → **0 违规** (层级依赖干净, 含 L0 内部)
- pytest 用时 10.01s

---

## v12.1.3 (2026-07-06) — P2 安全收口 + CI 3.9 门禁 + 核心模块补测 (795→824)

### 安全收口 (P2-1)
- **skill_spec.py:185 改调 `_safe_extractall`**: 原 `tar.extractall(tmpdir, filter='data')` 绕过统一入口
  - 在 Python 3.9 (本框架最低支持版本) 上无 filter 参数会抛 TypeError, 改调 security._safe_extractall 含 3.9-3.11 手动校验回退
  - 路径穿越防护统一入口闭合, 两处 extractall 均走 security 守卫

### 工程化 (P2-2)
- **CI 增 Python 3.9 兼容性门禁**: 原 test 矩阵仅测 3.12/3.13, 最低支持版本 3.9 无 CI 守护
  - 新增 `py39-compat` job: 实跑 pytest + 静态 AST 语法扫描
  - 防止 commit 声称修 3.9 实未触及 (如 a7073da 前的门槛更正事故)
  - 用 ubuntu-22.04 + actions/setup-python@v5 的 3.9 toolcache

### 可靠性治理 (P2-3)
- **broad except 静默吞掉已 0 处**: 剩余 52 处均合规记录错误 (log/print/raise)
- 续治边际收益已递减到接近零, 标记为持续项不强行改动 (收窄已记录错误的 except 类型风险大于收益)

### 测试盲区补齐 (P2-4)
- **cmd.py**: +12 用例, 覆盖 run_cmd (成功/失败/超时/异常/list/cwd) + check_tool
- **security.py**: +8 用例, 覆盖 _compute_sha256 (空/小/大chunk/二进制/确定性) — _safe_extractall 已由 test_safe_extractall 详测
- **llm_service.py**: +9 用例, 覆盖 call_llm (禁用/HTTPS守卫/insecure豁免/API错误/请求失败/prompt截断/system_prompt)
  - 用 importlib.reload 按用例 env 重算模块级常量, mock urllib.request.urlopen 避真实请求
- 缺测模块 27→24 (消除 cmd/security/llm_service 三项核心), 测试 795→824 (+29 零回归)

### 变更
- 测试: 795 → **824 个** (+29, 0 regression), 文件 44→47, 缺测模块 27→24
- pytest 用时 9.96s, arch-lint 75 模块 312 依赖 (跨层仍 0 违规)

---

## v12.1.2 (2026-07-06) — P1 测试盲区补齐 + arch-lint L0 环门禁 + vector NaN 守卫

### 测试盲区补齐 (P1-1/P1-2)
- **auto_learn.py**: +27 用例, 覆盖 _miss_dir/record_miss/has_miss/_extract_keywords/_summarize_error/_next_draft_id/_build_draft_md/_cleanup_miss/cmd_auto_learn
- **plugin_manager.py**: +23 用例, 覆盖 _extract_hooks/_extract_steps/_extract_description/_fmt_hooks/_get_plugins/_cmd_enable/disable/info/list/_load/_save_plugin_manifest/_update_manifest_for
- 缺测模块 28→27 (auto_learn+plugin_manager 两大文件补齐), 测试 745→795 (+50 零回归)

### 工程化 (P1-3)
- **arch-lint 增 L0 内部环硬检查**: 原 L0 工具层豁免层间互依赖, 但层内若成环则模块级 import 图不再干净 DAG — PROJECT_REVIEW §2.1 声明失真即因此
- 新增 `_detect_cycles_in_subgraph` 函数 (DFS 三色标记找环), 检出残留 L0 延迟环 `config←io_helpers←llm_service←utils`
- arch-lint 由"0 违规"改为"1 违规 (L0-cycle 已声明残留)"; 跨层违规仍 0

### 可靠性 (P1-4)
- **vector_recall matmul NaN 守卫**: char n-gram 矩阵在极端查询下触发数值溢出 (overflow/invalid/divide by zero RuntimeWarning)
- 一旦 scores 含 NaN, argpartition/argsort 排序行为异常, NaN 占据 top-K 挤掉有效结果
- 解法: `np.errstate(invalid/over/divide="ignore")` 包裹乘法 + NaN/inf 降为 -1.0 必落 top-K 外
- 87 warnings 中 7 次来自此处 → 0

### 变更
- 测试: 745 → **795 个** (+50, 0 regression), 缺测模块 28→27
- arch-lint: 0 违规 → 1 违规 (L0-cycle 已声明残留, 跨层仍 0)
- pytest 用时 9.84s

---

## v12.1.1 (2026-07-06) — 文档漂移根治复发修复 + 循环依赖声明失真更正

### 文档同步 (P2 复发)
- **P2 复发根治**: README.md 4 处 + SUMMARY.md 2 处 + ci/cangjie/build_and_test.sh 1 处测试数 "539 用例 / 32 文件 / 12s" → "745 用例 / 42 文件 / 10s"（commit `3191a01` 后补测累计 +105 用例未回填文档）
- **声明真实性更正**: PROJECT_REVIEW.md §2.1 §2.7 §3 §5 声称"模块级循环依赖 0 处、import 图干净 DAG"实为失真 — L0 工具层内残留 1 延迟环 `io_helpers→config→llm_service→(函数体内)utils→io_helpers`，arch-lint 豁免层内依赖故未报。本轮更正为"跨层循环 0 处，L0 内残留 1 延迟环"

### 变更
- 测试基线文档同步: 声明 539/640 → 实测 745 用例 / 42 文件 (9.91s)
- PROJECT_REVIEW 循环依赖声明失真更正（不改代码，仅改报告声明）

---

## v12.1.0 (2026-07-05) — 文档漂移根治 + 持续治理

### 文档同步 (P2)
- **P2-3 (跨四轮遗留)**: skill.yaml + SUMMARY.md categories 六数字改为实际值 (compile 174→76 / link 15→57 / platform 21→61 / dependency 16→29 / runtime 28→31)
- **P2-4 (跨三轮遗留)**: skill.yaml + pyproject.toml description "10步构建管线" → "11步构建管线"
- **P2-7**: README 4 处测试数 "512 用例 / 29 文件" → "539 用例 / 32 文件" + badge
- **P2-8**: SUMMARY.md 全量重生成（版本 v1.0→v12.1.0 / 模块 21→67 / 门禁 G0-G4→G0-G5 / 步骤 10→11 / categories / 项目 7→8 含 httpclient4cj）
- **P2-9**: ci/cangjie/build_and_test.sh G0 注释 "460 用例门禁" → "539 用例门禁"
- **P2-10**: 统一 semver 版本号，本条目对应 pyproject.toml v12.1.0

### 持续治理 (延续 v12.1)
- broad except 治理三批：5 处高危静默吞掉 + 35 处 IO/JSON 边界 + 8 处 YAML/subprocess 边界 (净治理 28 处，105→77)
- P1 并发写入竞态修复：JSONL 追加用 Lock + os.write 原子化
- P1-1 远程分发路径命令注入面闭合 (dispatch_v2._build_remote 白名单 + shlex.quote)
- 新增移植范式模板 templates/porting/ (C/C++/Rust/Go/Java → Cangjie)
- 归档数据漂移修正：markdown4cj 重建 + httpclient4cj 新建

### 变更
- 测试从 461 → **539 个** (+78, 0 regression)
- 测试文件从 27 → **32 个**
- pytest 全量用时 ~12s (539 passed)

---

## v12.1 (2026-07-04) — 安全审计 + 单测补齐 (P2/P3)

### 架构规划
- **新增 `ROADMAP.md`**: 记录 Python → 仓颉原生迁移路线图 (Phase 3-5)
  - 仓颉原生 `cj-runner` 已实现基础 10 步管线 (Phase 3)
  - 待移植高级功能: 知识图谱匹配、质量门禁、SBOM、Agent 协作等 (Phase 4-5)

### 安全修复 (P0-P2)
- **P0+P1 安全与可靠性** (5 项): 命令注入面、HTTP 工具统一、缓存原子性等
- **P2-2 port.py 滥用消除**: 移除 subprocess 滥用 + LLM 配置统一
- **P2-3+P2-4 命令注入面消除**: shell=True → shlex.split 全量替换
- **P2-3+P2-4 HTTP 工具统一**: 统一 urllib 调用路径
- **RAG score 归一化 bug**: 相对归一化替代硬编码 /10.0

### 单测补齐 (P3, +93 用例)
- `test_engine_v2.py` + `test_kg_cluster.py`: 52 个用例 (核心智能模块)
- `test_registry.py` + `test_kg_health.py`: 27 个用例 (注册表 + KG 健康度量)
- 其他模块补齐: dispatch_v2/dashboard/corpus_rag/agent_runner 等

### 变更
- 测试从 367 → **460 个** (+25%, 0 regression)
- 测试文件从 17 → **27 个**
- pytest 全量用时 ~12s (460 passed)

---

## v12.0 (2026-07-04) — 路线图执行: 代码拆分/单测补齐/扩展功能 (15项)

### 新增
- **F1 流水线 Gantt 图**: dashboard 增加 11 步构建步骤耗时水平条形图
- **F2 构建失败根因分类**: `root-cause <project>` 基于步骤+错误模式+知识图谱自动归因
- **F3 并行效率报告**: `metrics parallel` 计算 Step5/6/7 并行组加速比和效率
- **F4 AI 自动修复**: `auto-fix "<error>"` 支持 LLM (OpenAI API) + 规则回退
- **F5 补丁冲突检测**: `refresh-patch --conflicts` 检测同一文件被多个补丁修改
- **F6 一键回滚**: `rollback <project>` 从备份恢复源码 + 重置构建状态

### 架构拆分 (G1)
- `agent_runner.py` (998→906行) → `agent_topology.py` (88行): B1 拓扑视图拆分
- `skills_manager.py` (854→489行) → `skill_spec.py` (324行): B2 技能市场拆分
- 新增: `incremental_cache.py` (C4 文件级增量), `remote_cache.py` (C1 远程缓存)
- 新增: `agent_task.py` (P3-3 任务管理), `root_cause.py` (F2), `rollback.py` (F6), `auto_fix.py` (F4)

### 测试扩充 (G0)
- 新增 4 个测试文件: `test_dispatch_v2.py` (18)/`test_dashboard.py` (23)/`test_corpus_rag.py` (16)/`test_agent_runner.py` (13)
- 新增 3 个拆分模块测试: `test_incremental_cache.py`/`test_remote_cache.py`/`test_agent_task.py`
- 测试从 243 → **367 个** (+51%)

### 技术债清理
- `dashboard.py` bug 修复 (tuple unpack 崩溃)
- `skills_manager.py` 安全审查: post_install 白名单 + tar filter='data'
- 删除 3 个空目录, `.gitignore` 添加 `*.jsonl`/`_batch_reports/`
- 模块从 44 → 49 个, 代码行从 14,934 → 15,699

### 变更
- 测试从 243 → **367 个** (0 regression, 1.5s)
- CLI 命令从 30 → **37 个**
- 新增 5 个模块: `agent_topology`/`skill_spec`/`root_cause`/`rollback`/`auto_fix`

---

## v11.0 (2026-07-04) — Agent 协作框架 + G5 门禁

### 新增
- **子Agent协作框架 (v2)**: `agent spawn/dispatch/report/collect/status` 五子命令
  - 主Agent委派子Agent并行编译，子Agent加载SKILL+技能执行
  - `agent dispatch <proj1> <proj2...>` — 自动分配+执行+汇总
  - `agent spawn <project>` — 生成含SKILL铁律+技能注入的子Agent上下文
  - `agent report <project>` — 子Agent上报结构化结果 (G0-G5)
  - `agent collect [task-id...]` — 主Agent汇总检查，不合格自动打回
- **G5 功能完备性检查**: 自动扫描 `.cj` 模块数/类/函数/代码行/TODO标记
  - 完成率 ≥90% + 无 TODO → pass; ≥50% → partial; <50% → fail
- **`verify-build --rework=N`**: 质量门禁失败自动打回重试，最多N次
  - 失败自动写入 notes.md「打回记录」，重跑 build 管线
- **W5 打回重做协议检查**: `workflow-check` 新增 W5
  - 检查 manifest 中 rework_count、rework_history、notes.md 打回记录
- **`skills resolve <project>`**: 根据项目名+任务类型动态解析技能

### 变更
- 测试从 159 → **174 用例** (0 regression)
- CLI 命令从 23 → **30 个** (含 v2 子命令)
- `verify-build` 退出码: 全部通过 exit(0)，失败 exit(1)
- `workflow-check` 从 W1-W4 → **W1-W5**
- 远程仓库统一为 `atomgit.com`

### 修复 (Code Review P0-P2 清零)
- `.atomcode/skill.yaml`: version/author/graph_count/python/cangjie 数据刷新到 v11.0
- `SKILL.md`: "10步"→"11步" / G0-G4→G0-G5
- `cjc-run.py`: atomcode + engine-v1 补充到 HELP 文档
- `README.md`: CHANGELOG 链接 + LICENSE badge Apache→MIT
- `scripts/extract/`: 补 `__init__.py`
- `utils.py`: shell=True → shlex.split (防命令注入)
- Code Review 全量审计: 33模块 / 48项发现 → P0-P1 全清

---
## v10.0 (2026-07-03) — 平台工程完善

### 新增
- **Docker/DevContainer**: Dockerfile + docker-compose + VS Code DevContainer
- **Web 仪表盘实时化**: SSE 实时推送 + `cjc-run.py serve`
- **跨平台 CI 矩阵**: 4 平台 (ubuntu/macos/windows/harmonyos-cross)
- **macOS 代码签名**: codesign + notarytool 完整流水线
- **插件市场**: 3 内置插件 (validate_manifest/size_report/auto_changelog) + CLI 管理
- **RAG 兜底集成测试**: 11 个用例覆盖完整 RAG 流水线
- **Code Review**: 全量 13 维度审计 (33 模块 / 48 项发现)

### 变更
- 测试从 48 → **159 用例** (unit 48 + integration 34 + regression 19 + engine 58)
- CI 从 0 → 2 workflows (PR gate + 4-platform release)
- 管线从 10 步 → 11 步 (含 Step 2.5 预扫描 + 3 插件)
- 门禁从 G0-G4 → G0-**G5**

---

## v9.0 (2026-07-03) — 基础设施完善

### 新增
- **制品管理**: .gitignore 6 类构建缓存/增量/仪表盘忽略规则
- **知识图谱模板**: FIXME 交互式填充 + `--quick` 模式
- **README v8.0**: 对齐全部 13 轮迭代变更

---

## v8.0 (2026-07-03) — 测试基座建立

### 新增
- **48 单元测试** (6 模块: config/utils/driver/package/corpus/knowledge)
- **架构扩展**: 插件系统 (@step 装饰器) + 增量构建 (步骤级 hash)

### 变更
- 测试覆盖从 0% → 55%

---

## v7.0 (2026-07-03) — 可观测性增强

### 新增
- **build_metrics**: 构建耗时分析 (步骤级 + 异常检测)
- **dashboard**: HTML 可视化仪表盘
- 结构化日志 (JSON Lines + `CJC_JSON_LOG`)

---

## v6.0 (2026-07-03) — 打包与分发增强

### 新增
- **Strip + SHA256**: 多平台包签名 + 校验
- **自托管注册中心**: `cjc-run.py install` 本地 + AtomGit Releases

---

## v5.0 (2026-07-03) — 架构扩展 v1

### 新增
- **步骤级并行**: ThreadPoolExecutor (Step5-7 并行节省 30% 时间)
- **构建缓存**: SHA256 src_hash 缓存层

---

## v4.0 (2026-07-03) — 代码质量优化

### 新增
- **@step 注册表**: if-elif → 装饰器分发 (280行 → 1行)
- **结构化日志**: `log_json()` + `enable_json_logging()`

### 变更
- engine.py/dispatch.py v1 废弃 (DeprecationWarning)

---

## v3.0 (2026-07-03) — 管线修复

### 新增
- **步骤偏移修复**: step_num → step_key 真实键名
- **补丁自动应用**: Step 1 新增 1c 阶段
- **3 模块集成**: edit_tracker + workflow_checks + kb_quality 集成到管线
- **API 对齐**: corpus_rag 30 std 模块对齐 cangjie_runtime release/1.0
- build_in_harmonyos 流程差异分析

### 变更
- 步骤从 10 → 11 (含 Step 2.5)
- 门禁 QUALITY_GATES 补全 G5

---

## v2.0 (2026-07-03) — 版本号对齐

### 变更
- 仓颉版本: 0.50.3 → **1.0.5 LTS** (22 个文件)

---

## v1.0 (2026-07-02) — 初始版本

### 初始能力
- 26 Python 模块 / 5 仓颉原生模块
- 270 条知识图谱 (6 大类)
- 10 步构建管线 (G0-G4 门禁)
- 4 平台支持 (macOS/Linux/Windows/HarmonyOS)
- AtomCode + Magic-CLI + ACEHarness 三端集成
- 补丁管线 + HANDOFF 断点恢复
