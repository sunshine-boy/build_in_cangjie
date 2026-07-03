# mustache4cj

Mustache 模板引擎的仓颉语言移植版 — Logic-less 模板渲染。

## 语法支持
- `{{var}}` 变量插值（HTML 转义）
- `{{&var}}` / `{{{var}}}` 不转义插值
- `{{#section}}...{{/section}}` 节（真值/假值/数组迭代）
- `{{^inverted}}...{{/inverted}}` 反转节
- `{{! comment }}` 注释
- `{{>partial}}` 局部模板
- `{{=<% %>=}}` 定界符切换

## 使用
```bash
cd src/mustache4cj-demo
cjpm build
LD_LIBRARY_PATH=$CANGJIE_HOME/runtime/lib/darwin_aarch64_cjnative ./build/release/bin/main
```

## 许可
Apache-2.0
