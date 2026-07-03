package mustache4cj_parser.parser

import std.collection.ArrayList

// Mustache 标签类型
public enum TagType {
    | Text               // 普通文本
    | Variable           // {{var}} — HTML转义插值
    | UnescapedVariable  // {{{var}}} 或 {{&var}} — 不转义插值
    | Section            // {{#name}}...{{/name}} — 节
    | InvertedSection    // {{^name}}...{{/name}} — 反转节
    | Comment            // {{! comment }} — 注释
    | Partial           // {{>partial}} — 模板局部
    | DelimiterChange   // {{=<% %>=}} — 定界符切换
}

// Token — Mustache 模板的最小单元
public class Token {
    public var tagType: TagType
    public var value: String       // 标签名或文本内容
    public var children: ArrayList<Token>  // 节/反转节的子节点
    public var rawTag: String      // 原始标签字符串
    
    public init(tagType: TagType, value: String) {
        this.tagType = tagType
        this.value = value
        this.children = ArrayList<Token>()
        this.rawTag = ""
    }
}
