# mustache4cj 接口说明

统一 `package mustache4cj`, 引用方式 `import mustache4cj.*`

## 类型系统

### enum TagType
- `Text` — 普通文本
- `Variable` — `{{var}}` HTML 转义插值
- `UnescapedVariable` — `{{{var}}}` 或 `{{&var}}` 不转义
- `Section` — `{{#name}}...{{/name}}` 节
- `InvertedSection` — `{{^name}}...{{/name}}` 反转节
- `Comment` — `{{! comment }}` 注释
- `Partial` — `{{>partial}}` 局部模板
- `DelimiterChange` — `{{=<% %>=}}` 定界符切换

### class Token
- `type: TagType` — 标签类型
- `value: String` — 标签内容
- `children: ArrayList<Token>` — 子节点 (Section/InvertedSection)
- `indent: String` — 缩进 (Partial)

### class DataMap
轻量键值存储 (替代 HashMap):
- `func set(key: String, value: Any): Unit`
- `func get(key: String): ?Any`
- `func has(key: String): Bool`
- `func keys(): ArrayList<String>`

### class MustacheParser
- `init()` — 构造器, 默认 `{{` `}}` 定界符
- `func parse(template: String): ArrayList<Token>` — 解析模板为 Token 列表

### class Mustache
- `init()` — 构造器
- `func render(template: String, data: DataMap): String` — 渲染模板
- `func renderTokens(tokens: ArrayList<Token>, data: DataMap): String` — 渲染 Token 列表
- `func setPartials(partials: DataMap): Unit` — 设置局部模板
- `func clearPartials(): Unit` — 清除局部模板

## 使用示例
```cangjie
import mustache4cj.*

main() {
    let data = DataMap()
    data.set("name", "World")
    let m = Mustache()
    let result = m.render("Hello, {{name}}!", data)
    println(result)  // Hello, World!
}
```
