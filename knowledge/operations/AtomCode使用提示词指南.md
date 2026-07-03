# AtomCode 使用提示词指南 — 仓颉项目 AI 敏捷构建

> **适用场景**: 通过 AtomCode 加载 build_in_cangjie Skill，让 AI Agent 自主完成仓颉三方库移植/编译修复/跨平台适配  
> **前置条件**: 已运行 `setup_wizard.sh` 完成 13 步环境配置  
> **版本**: v1.0 | **最后更新**: 2026-07-03

---

## 〇、快速导航

| 场景 | 跳到 | 用时 |
|------|:---:|:--:|
| 🚀 零基础新手 — 第一次使用 | [§一 环境准备（一键安装）](#一环境准备一键安装) | 5 min |
| 📦 移植一个 C/Java/Go/Python 库到仓颉 | [§二 仓颉移植全流程提示词](#二仓颉移植全流程提示词) | 10 min |
| 🐛 编译失败了，AI 帮我修 | [§三 编译修复与知识图谱匹配](#三编译修复与知识图谱匹配) | 3 min |
| 🔄 批量构建 188 个库 | [§四 批量调度与并行构建](#四批量调度与并行构建) | 8 min |
| 📊 项目状态一览 | [§五 监控与诊断](#五监控与诊断) | 2 min |
| 🧠 理解 build_in_cangjie 是什么 | [§六 build_in_cangjie 工程能力全景](#六build_in_cangjie-工程能力全景) | 5 min |
| 🎯 直接复制粘贴的提示词模板 | [§七 提示词模板库（开箱即用）](#七提示词模板库开箱即用) | — |

---

## 一、环境准备（一键安装）

### 1.1 执行安装向导

在终端执行以下命令，自动完成仓颉工具链安装、Git/SSH 配置、仓库克隆、AtomCode Skill 注册等全部 13 步：

```bash
# 方式一: 远程执行 (推荐)
curl -fsSL https://atomgit.com/CodexBai/build_in_cangjie/raw/main/scripts/setup_wizard.sh | sh

# 方式二: 本地执行
cd build_in_cangjie && bash scripts/setup_wizard.sh
```

向导会自动完成：

```
Step 1   → 仓颉工具链安装 (Cangjie SDK 1.0.5 LTS + cjpm)
Step 2   → AtomGit 登录
Step 3   → Git 用户信息配置
Step 4   → SSH Key 生成与 AtomGit 绑定
Step 5   → 代码仓库克隆 (build_in_cangjie + cj-pkgs)
Step 6   → 环境变量写入 Shell RC
Step 7   → 必要目录创建
Step 8   → AtomCode CLI 安装
Step 9   → Python 安装确认
Step 10  → Python 库依赖安装 (pyyaml 等)
Step 11  → 系统电源选项设置 (防止休眠中断)
Step 12  → build_in_cangjie Skill 注册到 AtomCode
Step 13  → 启动 AtomCode
```

### 1.2 环境验证

安装完成后，在 AtomCode 中输入以下提示词验证：

```
执行 cjc-run.py platform all，确认当前平台和工具链状态
```

期望输出包含：
- OS/Arch 信息
- cjc / cjpm 版本号
- Python 版本
- 知识图谱条目数 (274 条)

### 1.3 AtomCode 中的 Skill 加载

在 AtomCode 对话中，只需说以下任意一句即可激活 build_in_cangjie Skill：

```
@build_in_cangjie 帮我移植 json4cj
```
或
```
激活 build_in_cangjie skill，我要构建一个仓颉项目
```

---

## 二、仓颉移植全流程提示词

以下提示词涵盖了从 C/Java/Python/Go/Rust 等源语言到仓颉的完整移植流程。

### 2.1 项目初始化与注册

```
@build_in_cangjie 注册新仓颉适配项目:
- 库名: json4cj
- 版本: 0.1.0
- 上游仓库: https://github.com/nlohmann/json
- 上游语言: C++
- 目标平台: macOS (arm64) + Linux (x86_64)
- 仓颉版本: 1.0.5 LTS

先执行 cjc-run.py init json4cj 0.1.0 注册项目，然后告诉我下一步做什么。
```

### 2.2 源码获取与预扫描

```
@build_in_cangjie 现在开始 Step 1 源码获取:

1. 先检查 archives/j/json4cj/0.1.0/ 下是否已有源码
2. 如无，clone 上游仓库到 src/ 目录
3. 备份源码作为补丁基线
4. 运行 cjc-run.py pre-scan json4cj 做预构建风险扫描
5. 把预扫描结果中所有 error 级别的问题列出来，逐项告诉我原因
```

预扫描会检查 8 项规则：
- 仓颉版本兼容性
- FFI 库可用性
- stdx 模块依赖
- Windows 路径长度
- macOS dylib quarantine
- 命名规范 (`{name}4cj`)
- 文件编码
- 跨平台兼容性

### 2.3 完整 11 步构建

```
@build_in_cangjie 对 json4cj 0.1.0 执行完整 11 步构建管线:

1. 先查看状态: cjc-run.py status json4cj
2. 执行构建: cjc-run.py build json4cj 0.1.0
3. 如果任何步骤失败:
   a. 用 cjc-run.py engine "<error message>" 匹配知识图谱
   b. 如果匹配成功 (confidence >= medium)，应用方案
   c. 如果匹配失败，手动分析修复后记录到 notes.md
   d. 使用 --resume-from=StepN 从断点恢复
4. 构建完成后运行 cjc-run.py verify-build json4cj 0.1.0 检查 G0-G5
5. G0: 干净构建 / G1: 产物完整 / G2: 功能可用 / G3: 可移植性
   G4: 档案完整 / G5: 上游功能 100% 实现
```

**管线步骤说明**:

| 步骤 | 操作 | 失败处理 |
|------|------|----------|
| Step 1 | 源码获取 + 备份 + 补丁应用 + Skills注入 | 检查 git/网络 |
| Step 2 | 工作流合规检查 + cjpm.toml 依赖解析 | 检查 cjpm.toml |
| Step 2.5 | 预构建风险扫描 (8 规则) | 按规则逐项修复 |
| Step 3 | 环境配置 (CC/CXX/交叉编译) | 检查编译器路径 |
| Step 4 | `cjpm build` 编译 (+ engine v2 错误匹配) | engine → RAG 兜底 |
| Step 5-7 | ⚡ 并行: cjpm test + cjfmt/cjlint + cjcov | 单独失败不阻塞 |
| Step 8 | Strip + SHA256 打包 | 检查产物路径 |
| Step 9 | 解压验证产物 | 检查可执行文件 |
| Step 10 | 收尾归档 + G0-G5 质量门禁 | 逐项检查 |

### 2.4 打包与分发

```
@build_in_cangjie json4cj 0.1.0 构建完成后:

1. 执行 cjc-run.py package json4cj 0.1.0 打包 (自动 Strip + SHA256)
2. 上传到 cj-pkgs: 使用 cjc-run.py install 或 ci/release-manager
3. 更新 PORTS_PLAN: 在 cj-pkgs/PORTS_PLAN/ 下更新 json4cj.md 状态
4. 如有跨平台补丁，运行 cjc-run.py refresh-patch json4cj 0.1.0 --auto
```

---

## 三、编译修复与知识图谱匹配

### 3.1 错误匹配工作流

```
@build_in_cangjie 编译报错了，错误信息是:
"error: unresolved reference to std.Collection"

请按以下步骤处理:
1. cjc-run.py engine "unresolved reference to std.Collection"
2. 查看匹配结果:
   - 如果 confidence >= high: 直接应用方案
   - 如果 confidence >= medium: 应用方案后验证
   - 如果 confidence < medium 或 无匹配: 进入 RAG 兜底
3. RAG 兜底: engine 自动查询 std 模块文档 (30个模块)
4. 修复后验证: cjpm build --clean
5. 如果这是新错误模式: cjc-run.py graph add --draft 添加到知识图谱
```

### 3.2 知识图谱使用 (274 条错误模式)

engine v2 提供五维评分 (TF-IDF + Jaccard + keyword + category + severity):

```
@build_in_cangjie 帮我在知识图谱中搜索所有 compile 类别的 error 级别条目，
关键词包含 "unresolved"
```

```
@build_in_cangjie 这是一个新的编译错误，帮我添加到知识图谱:
- 错误: cjc 报错 "type mismatch: expected Int64, got String"
- 类别: compile
- 严重度: error
- 触发方式: 在函数参数中传入 String 但声明为 Int64
- 解决方案: 使用 Int64.parse(input) 或 String.toInt64() 转换
- 验证: cjpm build --clean 通过

执行: cjc-run.py graph add --draft --quick
```

### 3.3 HANDOFF 断点恢复

```
@build_in_cangjie 之前的构建在 Step 4 失败了 (unresolved reference)，
我已经修复了源码，现在从 Step 4 恢复构建:

cjc-run.py build json4cj 0.1.0 --resume-from=Step4
```

HANDOFF 协议输出会自动记录：
- 项目/版本/当前步骤/失败原因
- 恢复命令
- 缺失依赖列表

---

## 四、批量调度与并行构建

### 4.1 依赖拓扑排序

```
@build_in_cangjie PORTS_PLAN.md 中有 188 个待移植库。
先帮我分析前 20 个简单库的依赖关系，按拓扑排序确定构建顺序:

1. cjc-run.py topology <project_dir> 分析每个库的依赖
2. 根据 cjpm.toml 提取依赖图
3. 按 Kahn 算法排序，确保被依赖项先构建
4. 输出排序后的构建列表
```

### 4.2 批量并行构建

```
@build_in_cangjie 批量构建以下仓颉项目 (按依赖顺序):
1. hello4cj 0.1.0
2. pinyin4cj 0.1.0
3. mustache4cj 1.0.0
4. json4cj 0.1.0
5. yaml4cj 0.1.0

使用 cjc-run.py dispatch plan 制定构建计划，
然后用 cjc-run.py dispatch run 并行执行 (依赖已满足的项并发)
```

### 4.3 管线内并行

构建管线内的 Step 5 (test)、Step 6 (lint)、Step 7 (cov) 自动并行执行，节省约 30% 构建时间。无需额外配置。

---

## 五、监控与诊断

### 5.1 构建状态总览

```
@build_in_cangjie 帮我查看所有已注册项目的构建状态:

cjc-run.py status
```

### 5.2 仪表盘查看

```
@build_in_cangjie 生成最新的 HTML 构建仪表盘:

cjc-run.py dashboard
```

仪表盘包含: 项目数、知识图谱条目数、构建次数、成功率、质量门禁通过率。

```
@build_in_cangjie 启动实时监控服务:

cjc-run.py serve --port=8765
```

浏览器打开 `http://localhost:8765` 查看 SSE 实时更新的项目状态、最近构建表格和统计卡片。

### 5.3 构建耗时分析

```
@build_in_cangjie 分析最近构建的性能:

cjc-run.py metrics          # 步骤级耗时报告 (平均/最短/最长/占比)
cjc-run.py metrics anomalies  # 异常变慢检测 (>30% 阈值)
cjc-run.py metrics history    # 最近 50 次构建历史
```

### 5.4 插件管理

```
@build_in_cangjie 查看当前激活的插件:

cjc-run.py plugin list
```

当前内置 3 个插件:
- `validate_manifest` — 构建前验证 manifest.yaml 完整性
- `size_report` — 构建后统计源码行数 + 产物大小
- `auto_changelog` — 收尾时自动生成 CHANGELOG 条目

### 5.5 知识图谱完整性检查

```
@build_in_cangjie 检查知识图谱完整性:

cjc-run.py graph validate --quick   # 快速校验 (KV⇔MD 配对 + FIXME 检测)
cjc-run.py graph validate           # 全量校验 (含 274 条 YAML 解析)
```

### 5.6 CI 模板生成

```
@build_in_cangjie 为当前项目生成 GitHub Actions 配置:

cjc-run.py ci-init                    # 生成 ci.yml + release.yml
cjc-run.py ci-init --workflow=ci      # 仅 CI (feat 分支 PR 触发)
cjc-run.py ci-init --workflow=release  # 仅 Release (4 平台矩阵)
```

---

## 六、build_in_cangjie 工程能力全景

### 6.1 核心数据

| 指标 | 数值 |
|------|:--:|
| Python 核心模块 | 31 个 |
| CLI 命令 | 28 个 |
| 知识图谱 (KV+MD) | 274 条 (6 大类) |
| 内置插件 | 3 个 |
| 自动化测试 | 174 个 (11 文件) |
| 质量门禁 | G0-G5 (6 道) |
| 支持平台 | macOS / Linux / Windows / HarmonyOS |
| CI Workflows | 2 个 (ci.yml + release.yml) |
| TPC 移植计划 | 188 个库 (4 阶段) |

### 6.2 能力矩阵

| 能力域 | 实现 | 状态 |
|--------|------|:--:|
| 构建管线 | 11 步 (源码→打包→验证→收尾) | ✅ |
| 错误匹配 | engine v2 (TF-IDF + Jaccard 五维评分) | ✅ |
| RAG 兜底 | 30 个 std 模块全文检索 | ✅ |
| 预扫描 | 8 项风险规则 | ✅ |
| 知识图谱 | 274 条错误模式 (compile/link/platform/dependency/toolchain/runtime) | ✅ |
| 断点恢复 | HANDOFF 协议 + build context 持久化 | ✅ |
| 质量门禁 | G0-G5 (含功能完备性检查) | ✅ |
| 步骤并行 | Step5+Step6+Step7 并行 (~30% 加速) | ✅ |
| 增量构建 | 步骤级 SHA256 hash 缓存 | ✅ |
| 构建缓存 | 源码 hash → 跳过无需变更的构建 | ✅ |
| 补丁管理 | 自动生成 + 自动应用历史补丁 | ✅ |
| 打包分发 | Strip + SHA256 + 多平台命名 | ✅ |
| 依赖拓扑 | Kahn 算法排序 | ✅ |
| 批量调度 | dispatch v2 + ThreadPoolExecutor | ✅ |
| 插件系统 | @step 装饰器 + plugins/ 动态发现 | ✅ |
| 结构化日志 | JSON Lines (CJC_JSON_LOG=1) | ✅ |
| 构建指标 | 步骤级耗时 + 异常检测 + 趋势 | ✅ |
| 实时仪表盘 | SSE 推送 + 暗色主题 HTML | ✅ |
| CI/CD | GitHub Actions (feat→main 门禁 + 4平台 Release) | ✅ |
| AI Agent | AtomCode Skill + Magic-CLI + CangjieMagic + ACEHarness | ✅ |
| Docker | Dockerfile + docker-compose + DevContainer | ✅ |
| macOS 签名 | codesign + notarytool + Hardened Runtime | ✅ |

### 6.3 工程目录速查

```
build_in_cangjie/
├── SKILL.md                    # ★ AtomCode Agent 契约 (15 铁律 + 决策树)
├── .atomcode/skill.yaml        # ★ Skill 注册清单 (11 工具 + 知识图谱)
├── cjc-run.py                  # ★ 统一 CLI 入口 (28 命令)
│
├── scripts/cjc/                # 核心引擎 (31 模块)
│   ├── driver.py               # 11 步构建管线 (@step 注册表)
│   ├── engine_v2.py            # 五阶段错误匹配引擎 (TF-IDF + Jaccard)
│   ├── corpus_rag.py           # RAG 兜底 (30 std 模块全文检索)
│   ├── pre_scan.py             # 8 规则预扫描
│   ├── atomcode_runner.py      # AtomCode Skill 上下文注入
│   ├── agent_runner.py         # CangjieMagic/Magic-CLI/ACEHarness 集成
│   ├── skills_manager.py       # CangjieSkills 注入 (6 类技能)
│   ├── plugin_manager.py       # 插件市场管理
│   └── ...
│
├── knowledge/graph/            # 知识图谱 (274 KV + 274 MD)
├── archives/                   # TPC 项目归档 (8 项目)
├── plugins/                    # 插件市场 (3 内置 + 自定义)
├── tests/                      # 自动化测试 (174 用例 / 11 文件)
├── ci/                         # CI/CD 脚本
├── .github/workflows/          # GitHub Actions (ci.yml + release.yml)
├── Dockerfile                  # Docker 镜像
├── .devcontainer/              # VS Code DevContainer
└── scripts/setup_wizard.sh     # ★ 13 步安装向导
```

---

## 七、提示词模板库（开箱即用）

### 7.1 🚀 新手入门

```
@build_in_cangjie 我是第一次使用，请引导我完成:

1. 检查环境: 执行 cjc-run.py platform all
2. 查看知识图谱: cjc-run.py graph list --count
3. 注册一个测试项目: cjc-run.py init hello4cj 0.1.0
4. 执行首次构建: cjc-run.py build hello4cj 0.1.0
5. 查看构建报告并解释每一步做了什么
```

### 7.2 📦 移植一个 JSON 解析库

```
@build_in_cangjie 帮我将 nlohmann/json 移植为仓颉库 json4cj:

1. 注册项目: cjc-run.py init json4cj 0.1.0
2. 设置上游信息:
   - upstream: https://github.com/nlohmann/json v3.11.3
   - 源语言: C++ (header-only)
   - 实现方式: FFI 封装 + 仓颉原生 wrapper
3. 预扫描风险: cjc-run.py pre-scan json4cj
4. 执行构建: cjc-run.py build json4cj 0.1.0
5. 编译失败时用 cjc-run.py engine "<error>" 匹配知识图谱
6. 每修复一个错误，记录到 archives/j/json4cj/0.1.0/notes.md
7. 全部通过后:
   a. cjc-run.py verify-build json4cj 0.1.0
   b. cjc-run.py finish json4cj 0.1.0 success
   c. 更新 cj-pkgs/PORTS_PLAN/json4cj.md 状态为已完成
```

### 7.3 🐛 编译报错修复

```
@build_in_cangjie 项目 json4cj 编译报错:

"Cangjie compile Error: type mismatch, expected Int64 but got String at src/parser.cj:42"

1. cjc-run.py engine "type mismatch, expected Int64 but got String"
2. 如果匹配到知识图谱条目:
   a. 查看 root_cause 和 solution
   b. 应用方案到源码
   c. 从断点恢复: cjc-run.py build json4cj 0.1.0 --resume-from=Step4
3. 如果无匹配:
   a. 分析报错行为: 第 42 行传入 String，应转为 Int64
   b. 修复源码: 使用 Int64.parse(value) 替代直接传参
   c. 验证: cd archives/j/json4cj/0.1.0/src && cjpm build --clean
   d. 记录到 notes.md: 时间/错误/修复方案/验证结果
   e. 添加到知识图谱: cjc-run.py graph add --draft --quick
```

### 7.4 🔄 跨平台构建

```
@build_in_cangjie 对 pinyin4cj 0.1.0 做跨平台构建验证:

1. 当前平台 (macOS arm64):
   cjc-run.py build pinyin4cj 0.1.0
2. 检查跨平台补丁:
   ls archives/p/pinyin4cj/0.1.0/patches/
3. 如果有补丁 → 自动应用后重试
4. 另一种平台:
   cjc-run.py platform compat pinyin4cj
   检查 G3 (可移植性) 是否通过
5. 生成补丁:
   cjc-run.py refresh-patch pinyin4cj 0.1.0 --auto
```

### 7.5 📊 批量项目健康检查

```
@build_in_cangjie 检查所有已注册项目的健康状态:

1. cjc-run.py status  → 列出所有项目
2. 对每个项目:
   a. cjc-run.py status <project>  → 最新构建状态
   b. cjc-run.py verify-build <project> → G0-G5 通过情况
   c. cjc-run.py graph validate --quick → 知识图谱健康度
3. 汇总:
   - 总项目数 / 成功数 / 失败数 / 成功率
   - 质量门禁通过率 (G0-G5)
   - 知识图谱待补全条目 (FIXME 标记)
4. 生成 cjc-run.py dashboard 并告诉我有哪些需要优先处理的问题
```

### 7.6 🧪 Docker 环境构建

```
@build_in_cangjie 使用 Docker 环境构建 json4cj:

1. 构建镜像: docker build -t build-in-cangjie .
2. 启动容器: docker compose up -d dev
3. 进入容器: docker compose exec dev bash
4. 在容器内构建:
   cjc-run.py build json4cj 0.1.0
5. 运行测试: pytest tests/ -v
```

### 7.7 🧠 CangjieMagic Agent 集成

```
@build_in_cangjie 生成 json4cj 0.1.0 的 CangjieMagic Agent:

1. cjc-run.py agent gen-dsl json4cj 0.1.0
2. 将生成的 .cj 文件复制到 CangjieMagic 项目的 src/ 目录
3. 在 cjpm.toml 中添加 magic 依赖
4. 运行 cjpm run 启动 Agent
5. Agent 自动执行: init → build → engine → verify → finish
```

---

## 八、常见问题排查

### 8.1 仓颉工具链未安装

```
错误: cjc: command not found
解决:
  1. curl -fsSL https://cangjie-lang.cn/download/1.0.5 下载 SDK
  2. 解压到 ~/cangjie/
  3. echo 'export PATH="$HOME/cangjie/bin:$PATH"' >> ~/.zshrc
  4. source ~/.zshrc && cjc --version
```

### 8.2 macOS dylib 签名拦截

```
错误: "cannot be opened because the developer cannot be verified"
解决:
  1. cjc-run.py platform detect  — 自动检测
  2. cjc-run.py platform env     — 自动清除 quarantine 标记
  或手动: xattr -d com.apple.quarantine /path/to/lib.dylib
```

### 8.3 cjpm 依赖下载失败

```
错误: "failed to download dependency"
解决:
  1. cjc-run.py topology <project_dir> — 分析依赖拓扑
  2. 检查 cjpm.toml 中依赖版本是否正确
  3. cjpm update — 强制更新依赖缓存
  4. 如果是 cj-pkgs 预编译包: cjc-run.py install <pkg> --source=atomgit
```

### 8.4 构建中断恢复

```
错误: 构建在 Step N 失败后中断
解决:
  1. cjc-run.py status <project>  — 查看中断步骤
  2. 修复报错后:
     cjc-run.py build <project> <version> --resume-from=StepN
  3. 或查看详细上下文:
     cat .build-contexts/<project>-<version>.json
```

---

## 九、进阶技巧

### 9.1 结构化日志

```bash
# 启用 JSON Lines 日志
export CJC_JSON_LOG=1
export CJC_JSON_LOG_FILE=build_output.jsonl
cjc-run.py build json4cj 0.1.0

# 分析日志
cjc-run.py metrics  # 耗时分析
```

### 9.2 自定义插件

```python
# plugins/my_check.py
from cjc.driver import step

@step("Custom: security-check")
def step_security_check(ctx):
    """构建后安全扫描"""
    import subprocess
    result = subprocess.run(["bandit", "-r", ctx["src_dir"]], capture_output=True)
    if result.returncode != 0:
        print(f"⚠ 安全问题: {result.stderr}")
```

放置到 `plugins/` 目录后，下次构建自动执行。

### 9.3 CI 门禁

GitHub Actions 配置已内置，feat 分支 PR 合入 main 时自动触发：
- Python 3.9 + 3.13 测试矩阵
- 知识图谱完整性检查
- Lint 检查

```bash
# 生成本地 CI 模板
cjc-run.py ci-init
```

---

> **本文档由 build_in_cangjie v11.0 工程数据生成**  
> **仓颉编译器版本**: 1.0.5 LTS | **知识图谱**: 274 条 | **测试**: 174 用例  
> **版权**: Copyright (c) 2026 CodexBai & allincoding | **许可证**: MIT
