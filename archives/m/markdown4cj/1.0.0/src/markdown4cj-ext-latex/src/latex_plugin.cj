package markdown4cj_ext_latex

import markdown4cj_core.{AbstractMarkdownPlugin, ParserBuilder, VisitorBuilder}
import std.collection.ArrayList

// JLatexMathPlugin — 移植自 JLatexMathPlugin.java
// LaTeX 数学公式渲染支持
public class LatexMathPlugin <: AbstractMarkdownPlugin {
    var blockBackgroundColor: String
    var inlineColor: String
    var fontSize: Int64
    
    public init() {
        this.blockBackgroundColor = "#F5F5F5"
        this.inlineColor = "#333333"
        this.fontSize = 16
    }
    
    public override func processMarkdown(text: String): String {
        // 将 $$...$$ 和 $...$ 渲染为带标记的文本
        processLatex(text)
    }
    
    func processLatex(text: String): String {
        let runes = toRuneList(text)
        var result = ""
        var i: Int64 = 0
        while (i < runes.size) {
            // 块级公式 $$...$$
            if (i + 1 < runes.size && runes[i] == r'$' && runes[i + 1] == r'$') {
                var end = i + 2
                while (end < runes.size - 1 && !(runes[end] == r'$' && runes[end + 1] == r'$')) { end++ }
                if (end < runes.size - 1) {
                    let formula = runesToString(runes, i + 2, end)
                    result = result + "\n[LaTeX: " + formula + "]\n"
                    i = end + 2
                } else {
                    result = result + String(runes[i]); i++
                }
            // 行内公式 $...$
            } else if (runes[i] == r'$') {
                var end = i + 1
                while (end < runes.size && runes[end] != r'$') { end++ }
                if (end < runes.size && end > i + 1) {
                    let formula = runesToString(runes, i + 1, end)
                    result = result + "[LaTeX:" + formula + "]"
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
    
    public override func configureParser(builder: ParserBuilder): Unit {
        // LaTeX 解析在 processMarkdown 中完成
    }
    
    public override func configureVisitor(builder: VisitorBuilder): Unit {
        // LaTeX 节点处理在 processMarkdown 中完成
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
