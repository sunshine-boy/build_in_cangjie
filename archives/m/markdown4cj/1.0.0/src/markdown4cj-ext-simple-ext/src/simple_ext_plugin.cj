package markdown4cj_ext_simple_ext

import markdown4cj_core.{AbstractMarkdownPlugin}

// SimpleExtPlugin — 移植自 SimpleExtPlugin.java
// 允许用户自定义简单的内联语法扩展
public class SimpleExtPlugin <: AbstractMarkdownPlugin {
    var delimiter: Rune
    var tagName: String
    
    public init(delimiter: Rune, tagName: String) {
        this.delimiter = delimiter
        this.tagName = tagName
    }
}
