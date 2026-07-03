package markdown4cj_ext_strikethrough

import markdown4cj_core.{AbstractMarkdownPlugin, VisitorBuilder, SpansFactoryBuilder}
import std.collection.ArrayList

// StrikethroughPlugin — 移植自 StrikethroughPlugin.java
public class StrikethroughPlugin <: AbstractMarkdownPlugin {
    public init() {}
    
    public override func processMarkdown(text: String): String {
        // 将 ~~text~~ 转换为 <del>text</del> 标记
        processStrikethrough(text)
    }
    
    func processStrikethrough(text: String): String {
        let runes = toRuneList(text)
        var result = ""
        var i: Int64 = 0
        while (i < runes.size) {
            if (i + 1 < runes.size && runes[i] == r'~' && runes[i + 1] == r'~') {
                var end = i + 2
                while (end < runes.size - 1 && !(runes[end] == r'~' && runes[end + 1] == r'~')) { end++ }
                if (end < runes.size - 1) {
                    let content = runesToString(runes, i + 2, end)
                    result = result + "<del>" + content + "</del>"
                    i = end + 2
                } else {
                    result = result + String(runes[i]); i++
                }
            } else {
                result = result + String(runes[i]); i++
            }
        }
        result
    }

    public override func configureVisitor(builder: VisitorBuilder): Unit {
        // 删除线节点已在 processMarkdown 中处理为 <del> 标签
    }
    
    public override func configureSpansFactory(builder: SpansFactoryBuilder): Unit {
        // 删除线 Span 工厂（预留接口）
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
