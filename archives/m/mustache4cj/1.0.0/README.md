# mustache4cj

Mustache 模板引擎的仓颉语言移植版 — Logic-less 模板渲染。

统一 `package mustache4cj`, 源码平铺在 `src/` 下。

## 语法支持
- `{{var}}` 变量插值（HTML 转义）
- `{{&var}}` / `{{{var}}}` 不转义插值
- `{{#section}}...{{/section}}` 节（真值/假值/数组迭代）
- `{{^inverted}}...{{/inverted}}` 反转节
- `{{! comment }}` 注释
- `{{>partial}}` 局部模板
- `{{=<% %>=}}` 定界符切换

## 模块映射

| 上游 | 仓颉文件 | 说明 |
|------|---------|------|
| spec v1.4 解析器 | `src/token.cj` + `parser_impl.cj` | Tokenizer + AST 解析器 |
| spec v1.4 渲染引擎 | `src/mustache.cj` | Context + Renderer |
| spec v1.4 验证 | `src/demo.cj` | 端到端验证 (16 测试用例) |

## 使用
```bash
cjpm build
# 或通过 cjc-run.py:
cjc-run.py build m/mustache4cj 1.0.0
```

## 许可
Apache-2.0
