package markdown4cj_ext_linkify

import markdown4cj_core.{AbstractMarkdownPlugin}
import std.collection.ArrayList

// LinkifyPlugin — 移植自 LinkifyPlugin.java
public class LinkifyPlugin <: AbstractMarkdownPlugin {
    public init() {}
    
    public override func processMarkdown(text: String): String {
        // 自动识别 URL 和 Email 并转为链接
        autoLinkUrls(text)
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
    
    func autoLinkUrls(text: String): String {
        // 简化实现：识别 http:// 和 https:// 链接
        let runes = toRuneList(text)
        var result = ""
        var i: Int64 = 0
        while (i < runes.size) {
            // Check if remaining text starts with http:// or https://
            let remaining = runesToString(runes, i, runes.size)
            if (remaining.startsWith("http://") || remaining.startsWith("https://")) {
                var end = i
                while (end < runes.size && runes[end] != r' ' && runes[end] != r'\n') { end++ }
                let url = runesToString(runes, i, end)
                result = result + "[" + url + "](" + url + ")"
                i = end
            } else {
                result = result + String(runes[i])
                i++
            }
        }
        result
    }
}
