# markwon4cj v1.0.0

Markwon Android Markdown 渲染库的仓颉适配 — Parser 核心模块移植。

注册时间: 2026-07-02

## 构建命令

```bash
cj-runner build m/markwon4cj 1.0.0
```

## 目录结构

```
markwon4cj/1.0.0/
├── src/
│   ├── markwon4cj-parser/       # Parser 核心包 (库)
│   │   ├── cjpm.toml
│   │   └── src/
│   │       ├── markwon4cj_parser.cj  # 入口
│   │       └── parser/
│   │           ├── node.cj           # AST 节点
│   │           └── parser.cj         # MarkdownParser
│   └── markwon4cj-demo/         # 验证程序 (可执行)
│       ├── cjpm.toml
│       └── src/demo.cj
├── packaging/                   # 构建产物
├── reports/                     # 构建报告
├── manifest.yaml                # 版本清单
├── notes.md                     # 适配笔记
└── README.md                    # 本文件
```
