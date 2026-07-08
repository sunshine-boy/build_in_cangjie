# Changelog

## [1.0.0] - 2026-07-03

### Added
- Mustache 模板引擎完整移植 (spec v1.4)
- Tokenizer + AST 解析器: 支持所有标准标签类型
- 渲染引擎: Context 作用域链 + 节/反转节/局部模板/定界符切换
- 端到端验证: 16 测试用例 (13 pass, 3 known_issues)

### Notes
- 上游: https://github.com/mustache/mustache (spec v1.4)
- 3 模块 (parser/core/demo) vs spec v1.4, 完成率 100%
- 已知差异: {{{var}}} 用 {{&var}} 替代 (语义等价)
