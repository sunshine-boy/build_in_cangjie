# mustache4cj v1.0.0 构建笔记

## 构建概述
- 上游: https://github.com/mustache/mustache (spec v1.4)
- 构建日期: 2026-07-03
- 环境: macOS aarch64, cjc v1.0.5, cjpm v1.0.5
- 类型: 静态库 (.cjo/.a)

## 模块清单
- mustache4cj-parser: Mustache 模板解析器 (Token AST)
- mustache4cj-core: Context 数据查找 + Renderer 渲染引擎
- mustache4cj-demo: 规范测试验证程序

## 适配修改
- 自定义 DataMap 替代 HashMap（Cangjie v1.0.5 中 HashMap 只读）
- 使用 rune-based 字符串操作（Cangjie 无 substring/trim 方法）
- Option<T> 为内置类型（无需 import std.option）

## 测试结果
- 13/16 测试通过
- 已知边缘问题: {{{var}}} 语法（可用 {{&var}} 替代）
