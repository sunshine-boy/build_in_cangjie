package markdown4cj_html

import markdown4cj_core.{MarkdownPlugin, AbstractMarkdownPlugin, MarkdownVisitor, SpannableBuilder, StyleType}
import markdown4cj_parser.parser.{AstNode, NodeType}
import std.collection.ArrayList

// HtmlPlugin — 移植自 HtmlPlugin.java
public class HtmlPlugin <: AbstractMarkdownPlugin {
    var inlineCss: Bool
    
    public init(inlineCss: Bool) {
        this.inlineCss = inlineCss
        super.`init`()
    }
    
    public override func processMarkdown(text: String): String {
        // 处理 HTML 标签 (简化实现: 仅支持基本标签)
        processHtmlTags(text)
    }
    
    func processHtmlTags(text: String): String {
        var result = ""
        var i: Int64 = 0
        while (i < text.size) {
            if (text[i] == UInt8(r'<') && i + 1 < text.size) {
                var end = i + 1
                while (end < text.size && text[end] != UInt8(r'>')) { end++ }
                if (end < text.size) {
                    let tag = text.substring(i + 1, end)
                    let tagLower = tag.toLowerCase()
                    // 支持的块级标签
                    if (tagLower == "hr" || tagLower == "/hr") {
                        result = result + "\n---\n"
                    } else if (tagLower.startsWith("h1") || tagLower == "/h1") {
                        // 忽略简单的 h1 标签
                    } else if (tagLower.startsWith("h2") || tagLower == "/h2") {
                    } else if (tagLower.startsWith("h3") || tagLower == "/h3") {
                    } else if (tagLower == "br" || tagLower == "/br") {
                        result = result + "  \n"
                    } else if (tagLower == "strong" || tagLower == "/strong" || tagLower == "b" || tagLower == "/b") {
                        result = result + "**"
                    } else if (tagLower == "em" || tagLower == "/em" || tagLower == "i" || tagLower == "/i") {
                        result = result + "*"
                    } else if (tagLower == "code" || tagLower == "/code") {
                        result = result + "`"
                    } else if (tagLower.startsWith("a ")) {
                        // 提取 href
                        let hrefStart = tagLower.indexOf("href=\"")
                        if (hrefStart >= 0) {
                            let urlStart = hrefStart + 6
                            let urlEnd = tagLower.indexOf("\"", urlStart)
                            if (urlEnd > urlStart) {
                                let url = tag.substring(urlStart, urlEnd)
                                result = result + "[" + url + "]"
                            }
                        }
                    } else if (tagLower == "/a") {
                    } else if (tagLower == "p" || tagLower == "/p") {
                        result = result + "\n"
                    } else {
                        // 未知标签: 保留原始内容
                    }
                    i = end + 1
                } else {
                    result = result + String(text[i])
                    i++
                }
            } else {
                result = result + String(text[i])
                i++
            }
        }
        result
    }
}
