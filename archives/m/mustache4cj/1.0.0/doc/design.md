# mustache4cj 设计文档

## 上游
- 仓库: https://github.com/mustache/mustache
- 版本: spec v1.4
- 许可证: Apache-2.0

## 模块映射

| 上游功能 | 仓颉文件 | 说明 |
|---------|---------|------|
| Mustache 解析器 | `src/token.cj` + `parser_impl.cj` | Tokenizer + AST: Text/Variable/Section/Inverted/Partial/Delimiter |
| 渲染引擎 | `src/mustache.cj` | Context scope chain + DataMap + Renderer |
| 验证程序 | `src/demo.cj` | 16 端到端测试用例 |

## 架构

```
.
├── doc/            设计文档与 API 说明
├── src/
│   ├── token.cj        TagType 枚举 + Token class
│   ├── parser_impl.cj  MustacheParser — 模板解析器
│   ├── mustache.cj     DataMap + Mustache 渲染引擎
│   └── demo.cj         端到端验证
└── cjpm.toml        仓颉包管理清单
```

## 移植关键决策

1. **Cangjie 无 HashMap**: 用 `ArrayList<String>` + `ArrayList<Any>` 实现 DataMap
2. **{{{var}}} → {{&var}}**: 上游 spec 两种不转义语法等价, 统一用 `{{&var}}`
3. **{{.}} 隐式迭代器**: 在上游 spec 中用于数组节当前元素, 提供 workaround
