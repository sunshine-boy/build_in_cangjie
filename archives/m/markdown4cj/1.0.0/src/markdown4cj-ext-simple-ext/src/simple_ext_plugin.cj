package markdown4cj_ext_simple_ext

import markdown4cj_core.{AbstractMarkdownPlugin}
import std.collection.ArrayList

// SimpleExtPlugin — 移植自 SimpleExtPlugin.java
// 允许用户自定义简单的内联语法扩展
public class SimpleExtPlugin <: AbstractMarkdownPlugin {
    var delimiter: Rune
    var tagName: String
    
    public init(delimiter: Rune, tagName: String) {
        this.delimiter = delimiter
        this.tagName = tagName
    }
    
    public override func processMarkdown(text: String): String {
        // 将 {delimiter}content{delimiter} 转换为 <tagName>content</tagName>
        processSimpleExt(text)
    }
    
    func processSimpleExt(text: String): String {
        let runes = toRuneList(text)
        var result = ""
        var i: Int64 = 0
        while (i < runes.size) {
            if (runes[i] == delimiter) {
                var end = i + 1
                while (end < runes.size && runes[end] != delimiter) { end++ }
                if (end < runes.size && end > i + 1) {
                    let content = runesToString(runes, i + 1, end)
                    result = result + "<" + tagName + ">" + content + "</" + tagName + ">"
                    i = end + 1
                } else {
                    result = result + String(runes[i]); i++
                }
            } else {
                result = result + String(runes[i]); i++
            }
        }
        result
    }

    func toRuneList(s: String): ArrayList<Rune> {
        let list = ArrayList<Rune>()
        for (r in s.runes()) { list.add(r) }
        list
    }

    func runesToString(runes: ArrayList<Rune>, start: Int64, end: Int64): String {
        var result = ""
        for (i in start..end) { result = result + String(runes[i]) }
        result
    }
}
