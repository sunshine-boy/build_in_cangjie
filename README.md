# build_in_cangjie — 仓颉编译智能工作站

> **AI 驱动的仓颉（Cangjie）语言自动化编译与移植框架**：一条命令走完「编译 → 测试 → 检查 → 打包 → 质量门禁」全流程，错误排障交给知识图谱，经验自动沉淀，下次构建更快。

[![License](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)
[![Cangjie](https://img.shields.io/badge/cangjie-1.0.5_LTS+-orange)](https://developer.huawei.com/consumer/cn/cangjie/)
[![Python](https://img.shields.io/badge/python-3.9+-blue)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Win%20%7C%20HarmonyOS-green)]()
[![Tests](https://img.shields.io/badge/tests-1286_passed-success)]()
[![Version](https://img.shields.io/badge/version-12.2.0-purple)](https://atomgit.com/CodexBai/build_in_cangjie/releases)

---

## 这是什么 / 适合谁

**build_in_cangjie** 借鉴 [build_in_harmonyos](https://atomgit.com/OpenHarmonyPCDeveloper/build_in_harmonyos) 的「编一次、记一次、下次更快」理念，为仓颉生态提供一站式的编译、诊断与移植工作台：

| 痛点 | 解决方案 |
|------|----------|
| 仓颉编译错误排障靠口口相传 | **287 条知识图谱** + 五维评分 + CangjieCorpus RAG 兜底（`engine` 命令） |
| 跨平台构建配置繁琐 | 四平台自动检测（macOS / Linux / Windows / HarmonyOS）+ 预编译风险扫描 |
| 批量构建无从下手 | ThreadPoolExecutor 并行调度（`dispatch` / `agent dispatch`） |
| 编译产物没质量保证 | **G0-G6 七道质量门禁** + 失败自动打回重做 |
| 构建经验无法沉淀 | 补丁管线 + 文件级增量构建 + 断点恢复（`--resume-from`） |
| CLI 重度依赖手动操作 | 一个 `cjc-run.py` 入口，**49 个命令**覆盖注册→构建→诊断→打包→发布 |

**适合谁用**

- 正在把 C/C++、Java/Kotlin 等库**移植到仓颉**、需要规范归档与全量翻译的开发者；
- 需要批量、可复现地**编译多个仓颉项目**、希望错误处理能自动化的团队；
- 想用 AI Agent（AtomCode / 子 Agent 协作）**托管仓颉编译流程**的开发者。

**设计公式**

```
AI（逻辑推理） + 结构化约束（SKILL 铁律） + 经验闭环（知识图谱） + 工程度量（监控/测试）
= 会成长的自动化编译平台
```

---

## ⚡ 最短上手（30 秒开始）

```bash
git clone git@atomgit.com:CodexBai/build_in_cangjie.git
cd build_in_cangjie
pip3 install pyyaml pytest        # 唯一外部依赖
pytest tests/ -v                  # 跑通 1286 个测试
python3 cjc-run.py --help         # 查看 49 个命令
```

然后注册并构建你的第一个仓颉项目：

```bash
python3 cjc-run.py init my-project 0.1.0
python3 cjc-run.py build my-project 0.1.0
```

---

## 📦 安装

### 方式一：一键安装向导（推荐）

自动检测 仓颉工具链 / Git / SSH / AtomCode / Python，并完成 Skill 注册：

```bash
sh scripts/setup_wizard.sh
```

### 方式二：Docker 开发容器

```bash
docker build -t build-in-cangjie .
# 挂载工作区与仓颉 SDK（从华为开发者官网下载后挂载）
docker run --rm -it \
  -v $(pwd):/workspace \
  -v $CANGJIE_HOME:/opt/cangjie \
  build-in-cangjie
```

### 环境要求

| 组件 | 版本 | 说明 |
|------|------|------|
| 仓颉 SDK | **1.0.5 LTS+** | `cjc` / `cjpm` / `cjfmt` / `cjlint` / `cjcov` |
| Python | 3.9+ | 推荐 3.12+（启用 tarfile data filter 路径穿越防护） |
| Git | 2.x | 版本控制与源码获取 |
| Docker | 可选 | 开发容器 / CI |

---

## 🚀 快速开始：完整 11 步构建

```bash
# 1. 注册项目（支持 --template=lib|cli|ffi 脚手架）
python3 cjc-run.py init my-project 0.1.0

# 2. 一键构建（自动: 依赖解析→预扫描→编译→测试→Lint→覆盖率→打包→验证）
python3 cjc-run.py build my-project 0.1.0

# 3. 编译出错？先用知识图谱诊断
python3 cjc-run.py engine "unresolved reference to std.collection"

# 4. 质量门禁验证（含自动打回，G5 完成率 <50% 自动重做）
python3 cjc-run.py verify-build my-project --rework=3

# 5. 打包发布（自动 Strip 瘦身 + SHA256 签名 + SBOM）
python3 cjc-run.py package my-project 0.1.0

# 6. 查看构建耗时与异常
python3 cjc-run.py metrics
```

构建中断后从断点恢复，无需重头再来：

```bash
python3 cjc-run.py build my-project --resume-from=Step4
```

---

## 🧭 典型使用场景

### 场景 1：错误诊断（engine 五维评分 + RAG 兜底）

```bash
$ python3 cjc-run.py engine "cannot find symbol x"
# 输出: 匹配知识条目 C012 → root_cause + solution + confidence
# 知识图谱未命中时 → 自动进入 auto-learn 草稿（A2 自动学习闭环）
```

### 场景 2：Java/Kotlin → 仓颉 移植（TPC 目录规范）

```bash
python3 cjc-run.py port analyze <git-url>     # 分析上游仓库结构
python3 cjc-run.py port scaffold <project>    # 生成移植脚手架
python3 cjc-run.py port plan <project>        # 生成 G5 映射表 + PORT_TRACKER.md
python3 cjc-run.py port list                  # 所有移植项目
```

已在 archives/ 下完成多库移植：`bc-java4cj`（4508 文件全量翻译）、`cjson4cj`、`curl4cj`、`httpclient4cj`、`markdown4cj`、`mustache4cj`、`dashu4cj`、`ini4cj`、`colorama4cj`、`strum4cj` 等。

### 场景 3：批量并行编译（dispatch）

```bash
python3 cjc-run.py dispatch plan  p1 p2 p3    # 生成批量计划
python3 cjc-run.py dispatch run   p1 p2 p3 --parallel 4   # 并行构建
python3 cjc-run.py dispatch status            # 进度查看
```

### 场景 4：AI Agent 子 Agent 协作

```bash
python3 cjc-run.py agent spawn    m/markdown4cj 1.0.0   # 生成子 Agent 上下文
python3 cjc-run.py agent dispatch m/markdown4cj s/xxx4cj # 并行委派编译
python3 cjc-run.py agent report   m/markdown4cj 1.0.0   # 上报结果
python3 cjc-run.py agent collect                         # 汇总检查 G0-G6，不合格打回
```

---

## 📁 项目结构

```
build_in_cangjie/
├── cjc-run.py                  # ★ 唯一 CLI 入口（49 个命令，命令注册表模式）
├── scripts/
│   ├── setup_wizard.sh         # 一键安装向导
│   ├── docker-entrypoint.sh    # Docker 容器入口
│   ├── cj-runner/              # 仓颉原生实现的 runner（src/*.cj，7 模块）
│   └── cjc/                    # ★ 核心引擎（112 个 Python 模块 + steps/ 子包）
│       ├── driver.py           #   11 步构建管线（注册表 + 并行 + 缓存 + 增量）
│       ├── engine_v2.py        #   错误引擎 v2（五维评分 + RAG 兜底）
│       ├── verify.py           #   G0-G6 质量门禁（verify_g5 / verify_g6）
│       ├── platform.py         #   四平台检测 + 交叉编译
│       ├── dispatch_v2.py      #   并行批量调度
│       ├── port*.py            #   TPC 移植自动化（分析/脚手架/代码生成）
│       ├── agent_*.py          #   子 Agent 协作框架（spawn/dispatch/collect/memory）
│       ├── auto_fix.py         #   AI 自动修复建议（LLM）
│       ├── root_cause.py       #   构建失败根因分类
│       ├── remote_cache.py     #   远程构建缓存 + incremental_cache.py 文件级增量
│       ├── patch_pipeline.py   #   补丁管线（生成→验证→冲突检测→应用→回滚）
│       ├── sbom_collector.py   #   CycloneDX SBOM 聚合
│       ├── dashboard.py        #   HTML 仪表盘（Gantt 图 + 热力图）
│       └── live_server.py      #   SSE 实时监控
├── knowledge/                  # ★ 知识图谱（287 条 + 五维评分 + RAG 语料）
│   ├── graph/index.tsv         #   287 条错误模式索引
│   ├── graph/C001-C530.kv      #   知识条目（KV）
│   └── doc/C001-C530.md        #   详细文档（MD）
├── archives/                   # ★ 构建档案（TPC 三方库目录规范）
│   ├── TPC_DIRECTORY_SPEC.md   #   113 库清单 + 目录规范
│   ├── b/bc-java4cj/           #   实际移植库（按首字母分组 a/…z/）
│   ├── c/cjson4cj/ colorama4cj/ curl4cj/
│   └── .build-cache/ .incremental/ .vector_cache/
├── templates/                  # 项目脚手架：cjpm-lib / cjpm-cli / cjpm-ffi / porting
├── plugins/                    # 插件系统（@step 装饰器 + 动态发现）
├── tests/                      # 90 个测试文件 / 1286 用例
├── ci/cangjie/                 # setup.sh + build_and_test.sh + upload.sh
├── .github/workflows/          # ci.yml + dispatch.yml + release.yml
├── docs/api.md                 # Python API 参考
├── SKILL.md                    # Agent 契约（15 条铁律 R1-R15 + W1-W5 规程）
├── Dockerfile / docker-compose.yml
├── CONTRIBUTING.md / KNOW_YOUR_WHY.md / WORKFLOW.md / SUMMARY.md
└── CHANGELOG.md                # 版本变更记录
```

---

## 🛠️ 核心能力

### 11 步构建管线

```
Step 1     注册 + 源码获取 + 补丁应用 + SKILL 注入 + 编辑追踪快照
Step 2     工作流合规检查（W1-W5）+ 依赖解析安装（cjpm.toml + 拓扑排序）
Step 2.5   预构建风险扫描（仓颉版本 / FFI 库 / stdx 兼容 / 跨平台）
Step 3     环境配置（CC/CXX + 交叉编译参数）
Step 4＊   cjpm build 编译（缓存 + 增量跳过 + engine 错误诊断）
Step 5 ⚡  cjpm test 测试
Step 6 ⚡  cjfmt + cjlint 检查
Step 7 ⚡  cjcov 覆盖率            ← 5-7 三步并行，节省约 30% 时间
Step 8     打包归档（Strip + SHA256 签名 + {name}-{ver}-{platform}-{arch}.tar.gz）
Step 9     部署验证（解压 + 产物检查 + 可执行文件识别）
Step 10    收尾归档（补丁生成 + G0-G6 门禁 + 知识缺口检查 + 摘要 + 定稿）
```

> ＊ Step 4 支持构建缓存（src_hash 命中跳过）与文件级/符号级增量构建；中断后用 `--resume-from=StepN` 恢复（.build-contexts/ 自动记录状态）。

### 质量门禁 G0-G6

| 门禁 | 检查内容 | 不通过后果 |
|------|----------|-----------|
| G0 | 项目能干净构建 | 不允许进入下一步 |
| G1 | 构建产物完整（二进制/库/头文件） | 不允许打包 |
| G2 | 功能可用（测试全部通过） | 标注警告 |
| G3 | 跨平台可移植性 | 标注平台限制 |
| G4 | 档案完整（manifest/报告/笔记） | 标注待完善 |
| G5 | 功能完备性（扫描 .cj 模块/类/函数/TODO） | 完成率 <50% → 打回重做 |
| G6 | API 覆盖与测试映射 | API 覆盖率 <80% → 打回重做 |

> `verify-build --rework=N`：门禁失败时自动写入 notes.md 打回记录，重跑构建，最多重试 N 次。

### 知识图谱（287 条，六大类别）

| 类别 | 代码范围 | 条目数 | 典型错误 |
|------|----------|:---:|----------|
| 编译错误 | C001-C099 | 188 | 泛型推断失败、型变规则违反、模式不穷举 |
| 运行时错误 | C500-C599 | 28 | 空引用、死锁、内存泄漏、数据竞争 |
| 平台错误 | C200-C299 | 21 | macOS dylib 隔离、HarmonyOS ELF 签名 |
| 工具链错误 | C400-C499 | 19 | cjpm.toml 语法、ICE 编译器崩溃 |
| 依赖错误 | C300-C399 | 16 | cjpm.lock 冲突、stdx 版本不兼容 |
| 链接错误 | C100-C199 | 15 | 符号缺失、库架构不匹配、LTO 失败 |

诊断链路：`错误输入 → 词元分解 → 关键词 40% + Jaccard 30% + 阶段加权 15% 粗筛 → root_cause/solution 精排 → 平台过滤 → CangjieCorpus RAG 兜底 → 输出修复建议`

### 多平台支持

| 平台 | 交叉编译目标 | 特异规则 |
|------|--------------|----------|
| macOS | `x86_64-apple-darwin` | dylib 隔离、xattr 签名 |
| Linux | `x86_64-linux-gnu` | glibc vs musl、seccomp |
| Windows | `x86_64-windows-msvc` | 长路径 MAX_PATH、CRLF |
| HarmonyOS | `aarch64-linux-ohos` | /tmp 只读、ELF 签名、SELinux |

---

## 💻 CLI 命令参考（49 命令，`python3 cjc-run.py <cmd>`）

| 分类 | 命令 |
|------|------|
| 项目管理 | `init`（含 `--template=` 脚手架）`status` `build`（含 `--resume-from`）`package` `finish` `decompose` `rollback` |
| 编译/测试 | `resolve-deps`（含 `--install`）`pre-scan` `test` `lint` `cov` `verify-build`（`--rework=N`） |
| 智能诊断 | `engine "<error>"` `root-cause [analyze]` `auto-fix` `graph list/add/validate/metrics` `corpus sync/status` `auto-learn` `kg-health` |
| 可观测性 | `metrics` `metrics anomalies/history` `dashboard` `summary` `serve`（SSE + systemd/launchd）`trace` |
| 平台/移植 | `platform detect/env/cross` `adapt-hos` `port analyze/scaffold/plan/list` |
| 批量/Agent | `dispatch plan/run/status` `agent spawn/dispatch/report/collect/status/topology/memory/super-collect` `workflow-check` `track` `skills sync/list/use/inject/resolve/create/export/install/info/search` |
| 缓存/补丁 | `cache status/push/pull/check` `incremental check/save/report/graph` `refresh-patch` |
| 版本/文档 | `version bump/set/show` `changelog generate/show` `docgen` `ci-init` |
| 分发/SBOM | `install` `cj-pkgs list/install/git-push/push/pull/exists` `sbom collect/summary/list` `kg-sync status/push/pull/stats` `kg-cluster list/info/similar/query/preload` |
| 维护 | `archives cleanup/status` `plugin list/info/enable/disable/install/search/create` |

---

## 📊 项目规模（v12.2.0 实测）

| 指标 | 数值 |
|------|------|
| CLI 命令 | **49 个**（cjc-run.py 命令注册表） |
| Python 模块 | **123 个**（112 主模块 + 11 steps） |
| 测试用例 | **1286 个**（90 文件，`pytest --collect-only` 实测） |
| 知识图谱 | **287 条**（KV+MD 双格式） |
| 质量门禁 | **7 道**（G0-G6 + 自动打回重做） |
| SKILL 铁律 | 15 条（R1-R15）+ W1-W5 工作流规程 |
| 支持平台 | 4 个（macOS / Linux / Windows / HarmonyOS） |
| TPC 库清单 | 113 个；已完成移植 bc-java4cj（4508 文件 / 311872 行）等 10+ 库 |
| CI 工作流 | 3 个（ci / dispatch / release） |
| 构建缓存 | SHA256 + 步骤/文件/符号三级增量 + 远程缓存 |
| 外部依赖 | 仅 pytest + pyyaml（框架本体零依赖） |

---

## 🧪 开发与测试

```bash
# 安装开发依赖（或直接使用仓库内 scripts/ 路径）
pip3 install -e ".[dev]"

# 全部测试（1286 用例）
pytest tests/ -v

# 结构化 JSON 日志
export CJC_JSON_LOG=1
export CJC_JSON_LOG_FILE=build.jsonl
python3 cjc-run.py build my-project 0.1.0

# HTML 仪表盘
python3 cjc-run.py dashboard
```

架构约束见 `scripts/arch-layers.json`（`scripts/arch-lint.py` 校验分层依赖）。

---

## 🤝 贡献

欢迎通过 Issue / PR 参与：

- **提 Issue**：报告 Bug、功能建议、认领 TPC 库适配任务；
- **提交 PR**：遵循 TPC 命名规范（`{library_name}4cj` + `archives/{letter}/` 归档，见 SKILL.md R11/R12）；
- **扩充知识图谱**：在 `knowledge/graph/` 加 KV + 更新 `index.tsv` + `knowledge/doc/` 补 MD；
- **开发插件**：参考 `plugins/__init__.py` 的 `@step` 装饰器模板；
- **质量要求**：提交前 `pytest tests/ -v` 全绿，并通过 `cjc-run.py workflow-check`（W1-W5）。

详见 [CONTRIBUTING.md](./CONTRIBUTING.md)、[SKILL.md](./SKILL.md)（Agent 契约）、[WORKFLOW.md](./WORKFLOW.md)、[KNOW_YOUR_WHY.md](./KNOW_YOUR_WHY.md)。

---

## 📜 License

MIT © 2026 [CodexBai](https://atomgit.com/CodexBai/build_in_cangjie) & allincoding

**统一入口**

- 源码仓库：[atomgit.com/CodexBai/build_in_cangjie](https://atomgit.com/CodexBai/build_in_cangjie)
- 预编译包仓库（cj-pkgs）：[atomgit.com/CodexBai/cj-pkgs](https://atomgit.com/CodexBai/cj-pkgs)
- 版本变更：[CHANGELOG.md](./CHANGELOG.md) ｜ 统计仪表盘：[SUMMARY.md](./SUMMARY.md)
- 参考上游：build_in_harmonyos（「编一次、记一次、下次更快」理念来源）