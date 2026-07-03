# markdown4cj

Markwon v4.6.2 的仓颉语言移植版 — Markdown 解析与渲染引擎。

## 功能
- 完整的 Markdown 解析 (AST 节点树)
- 插件化架构 (Plugin/Visitor/SpanFactory 模式)
- 14 个功能模块 (解析/核心/HTML/图片/编辑器/语法高亮/扩展等)
- 跨平台纯仓颉实现，零外部依赖

## 使用
```bash
cd src/markdown4cj-demo
cjpm build
LD_LIBRARY_PATH=$CANGJIE_HOME/runtime/lib/darwin_aarch64_cjnative ./build/release/bin/main
```

## 许可
Apache-2.0
