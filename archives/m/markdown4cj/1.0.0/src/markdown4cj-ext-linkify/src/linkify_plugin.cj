package markdown4cj_ext_linkify

import markdown4cj_core.{MarkdownPlugin, AbstractMarkdownPlugin}
import markdown4cj_parser.parser.{AstNode, NodeType}

// LinkifyPlugin — 移植自 LinkifyPlugin.java
public class LinkifyPlugin <: AbstractMarkdownPlugin {
    public init() { super.`init`() }
    
    public override func processMarkdown(text: String): String {
        // 自动识别 URL 和 Email 并转为链接
        autoLinkUrls(text)
    }
    
    func autoLinkUrls(text: String): String {
        // 简化实现：识别 http:// 和 https:// 链接
        var result = ""
        var i: Int64 = 0
        while (i < text.size) {
            if (text.substringFrom(i).startsWith("http://") || text.substringFrom(i).startsWith("https://")) {
                var end = i
                while (end < text.size && text[end] != UInt8(r' ') && text[end] != UInt8(r'\n')) { end++ }
                let url = text.substring(i, end)
                result = result + "[" + url + "](" + url + ")"
                i = end
            } else {
                result = result + String(text[i])
                i++
            }
        }
        result
    }
}
