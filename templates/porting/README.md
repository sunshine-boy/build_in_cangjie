# 移植范式（Porting Paradigm）

本工程 `archives/` 下存在**两种归档范式**，对应不同来源的上游库。新建归档前必须先判断上游性质，选择正确范式。

## 范式判断

```
上游仓库是否含 .cj 文件?
  ├─ 是 → 仓颉原生库 (gitcode/Cangjie-TPC/* 系列)
  │       → 用「镜像范式」(Mirror Paradigm)
  │       → 归档结构 = 上游结构原样快照
  │       → 实例: httpclient4cj, markdown4cj
  │
  └─ 否 → C/C++/Rust/Go/Java 库
          → 用「移植范式」(Porting Paradigm)  ← 本文档重点
          → 归档结构 = 自建仓颉工程 + 移植映射
          → 实例: cjson4cj, mustache4cj
```

## 移植范式（本模板）

适用于上游为 C/C++/Rust/Go/Java 的库。需**逐文件翻译为仓颉**，自建 cjpm 工程结构，记录模块映射与踩坑笔记。

### 归档目录结构

```
archives/{letter}/{name}4cj/
├── manifest.yaml                    项目级 (id/name/repo_url/category)
└── {version}/
    ├── manifest.yaml                版本级 (source.adaptation/modules/upstream_version)
    ├── README.md                    模块映射表 (上游文件 → 仓颉模块)
    ├── notes.md                     踩坑记录 (语法差异/关键字冲突/运算符差异)
    └── src/                         自建仓颉源码 (非上游复制)
        ├── {name}4cj-core/          核心库子包 (cjpm.toml + src/*.cj)
        ├── {name}4cj-utils/         工具子包 (可选)
        ├── {name}4cj-fuzz/          模糊测试子包 (可选)
        └── {name}4cj-demo/          可执行 demo (依赖 core/utils, 作构建入口)
```

### 关键原则

1. **包命名**: 遵循 SKILL.md §1 R11，必须 `{library}4cj`（如 cjson4cj/mustache4cj）
2. **构建入口**: 多模块项目选**可执行 demo** 作为 `build_config.src_dir`，cjpm path 依赖会连带编译静态库子包
3. **cjpm 1.0.5 限制**: 不支持 workspace，无顶层 cjpm.toml；每个子包独立 cjpm.toml + path 依赖
4. **src-dir 字段**: cjpm.toml 中 `src-dir = ""`（源码在子包根的 src/，非 src-dir 指向的子目录）
5. **output-type**: 静态库子包用 `static`，demo 用 `executable`，ffi 用 `dynamic`

### 必备文件

| 文件 | 用途 | 模板 |
|------|------|------|
| `manifest.yaml` (项目级) | 项目注册 | `templates/porting/manifest-project.yaml` |
| `manifest.yaml` (版本级) | 移植映射 + 质量门禁 | `templates/porting/manifest-version.yaml` |
| `README.md` | 模块映射表 + 构建说明 | `templates/porting/README.md` |
| `notes.md` | 踩坑记录 | `templates/porting/notes.md` |
| `cjpm.toml` (静态库) | 核心子包配置 | `templates/porting/cjpm-static.toml` |
| `cjpm.toml` (可执行) | demo 子包配置 | `templates/porting/cjpm-executable.toml` |

### 移植工作流

1. **注册**: `cjc-run.py register {name}4cj` 生成项目级 manifest
2. **预扫描**: 分析上游文件清单，规划模块划分（core/utils/fuzz/demo）
3. **移植**: 逐文件翻译 .c/.cpp/.rs → .cj，处理语法差异（见 notes.md 模板的常见坑）
4. **构建**: `cjc-run.py build {letter}/{name}4cj` → Step4 编译，逐坑修复
5. **验证**: G0 干净构建 → G5 完备性（API 覆盖率对比上游）
6. **归档**: notes.md 记录所有踩坑，manifest 填写 source.modules 映射

### 已验证的移植归档

| 归档 | 上游语言 | 上游版本 | 模块数 | 状态 |
|------|----------|----------|--------|------|
| `c/cjson4cj` | C | v1.7.19 | 4 (core/utils/fuzz/demo) | built (G0/G1/G4/G5 pass, G2 环境阻塞) |
| `m/mustache4cj` | C++ | — | 2 (core/parser + demo) | built |

### 镜像范式（对照）

仓颉原生库用镜像范式，结构 = 上游原样，无需翻译。详见 `httpclient4cj`/`markdown4cj` 归档。两种范式**不可混用**：移植范式不会有上游真实 .cj，镜像范式不会有 notes 踩坑记录。
