package markdown4cj_html

import markdown4cj_core.{AbstractMarkdownPlugin}
import std.collection.ArrayList

// HtmlPlugin — 移植自 HtmlPlugin.java
public class HtmlPlugin <: AbstractMarkdownPlugin {
    var inlineCss: Bool
    
    public init(inlineCss: Bool) {
        this.inlineCss = inlineCss
    }
    
    public override func processMarkdown(text: String): String {
        // 处理 HTML 标签 (简化实现: 仅支持基本标签)
        processHtmlTags(text)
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
    
    func toLower(s: String): String {
        var result = ""
        for (r in s.runes()) {
            if (r >= r"A" && r <= r"Z") {
                let code = match (r as Int64) { case Some(v) => v; case None => 0 }
                result = result + String(Rune(code + 32))
            } else {
                result = result + String(r)
            }
        }
        result
    }
    
    func processHtmlTags(text: String): String {
        let runes = toRuneList(text)
        var result = ""
        var i: Int64 = 0
        while (i < runes.size) {
            if (runes[i] == r'<' && i + 1 < runes.size) {
                var end = i + 1
                while (end < runes.size && runes[end] != r'>') { end++ }
                if (end < runes.size) {
                    let tag = runesToString(runes, i + 1, end)
                    let tagLower = toLower(tag)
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
                        let hrefStr = "href=\""
                        match (tagLower.indexOf(hrefStr)) {
                            case Some(hrefStart) =>
                                let urlStart = hrefStart + hrefStr.size
                                match (tagLower.indexOf("\"", urlStart)) {
                                    case Some(urlEnd) =>
                                        if (urlEnd > urlStart) {
                                            let url = runesToString(toRuneList(tag), urlStart, urlEnd)
                                            result = result + "[" + url + "]"
                                        }
                                    case None => ()
                                }
                            case None => ()
                        }
                    } else if (tagLower == "/a") {
                    } else if (tagLower == "p" || tagLower == "/p") {
                        result = result + "\n"
                    }
                    i = end + 1
                } else {
                    result = result + String(runes[i])
                    i++
                }
            } else {
                result = result + String(runes[i])
                i++
            }
        }
        result
    }
}
