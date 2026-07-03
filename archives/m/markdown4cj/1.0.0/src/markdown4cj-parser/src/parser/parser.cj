package markdown4cj_parser.parser

import std.collection.ArrayList

public class MarkdownParser {
    public init() {}

    public func parse(input: String): AstNode {
        let doc = makeDocument()
        let lines = input.split("\n")
        var i: Int64 = 0

        while (i < lines.size) {
            let line = lines[i]
            let trimmed = line.trimStart()

            // Heading
            let hLevel = getHeadingLevel(trimmed)
            if (hLevel > 0) {
                let h = makeHeading(hLevel)
                parseInlines(h, extractHeadingText(trimmed, hLevel))
                doc.addChild(h)
                i++; continue
            }

            // Thematic break
            if (isThematicBreak(trimmed)) {
                doc.addChild(makeThematicBreak())
                i++; continue
            }

            // Fenced code block
            if (trimmed.startsWith("```")) {
                let info = substringFrom(trimmed, 3)
                i++; var code = ""
                while (i < lines.size && !lines[i].trimStart().startsWith("```")) {
                    if (code != "") { code = code + "\n" }
                    code = code + lines[i]; i++
                }
                if (i < lines.size) { i++ }
                doc.addChild(makeFencedCodeBlock(info, code))
                continue
            }

            // Block quote
            if (trimmed.startsWith("> ")) {
                let bq = makeBlockQuote()
                let qp = makeParagraph()
                parseInlines(qp, substringFrom(trimmed, 2))
                bq.addChild(qp); doc.addChild(bq)
                i++; continue
            }

            // Unordered list
            if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
                let list = makeBulletList()
                while (i < lines.size) {
                    let l = lines[i].trimStart()
                    if (!l.startsWith("- ") && !l.startsWith("* ")) { break }
                    let li = makeListItem(); let lp = makeParagraph()
                    parseInlines(lp, substringFrom(l, 2))
                    li.addChild(lp); list.addChild(li); i++
                }
                doc.addChild(list); continue
            }

            // Empty line
            if (line == "") { i++; continue }

            // Paragraph
            let para = makeParagraph()
            parseInlines(para, line)
            doc.addChild(para)
            i++
        }
        doc
    }

    private func parseInlines(parent: AstNode, text: String): Unit {
        if (text == "") { return }
        let runes = toRuneList(text)
        var i: Int64 = 0

        while (i < runes.size) {
            let ch = runes[i]

            // Inline code
            if (ch == r'`') {
                var end = i + 1
                while (end < runes.size && runes[end] != r'`') { end++ }
                if (end < runes.size) {
                    parent.addChild(makeCodeInline(runesToString(runes, i + 1, end)))
                    i = end + 1; continue
                }
            }

            // Bold **text**
            if (i + 1 < runes.size && ch == r'*' && runes[i + 1] == r'*') {
                var end = i + 2
                while (end < runes.size - 1 && !(runes[end] == r'*' && runes[end + 1] == r'*')) { end++ }
                if (end < runes.size - 1) {
                    let se = makeStrongEmphasis()
                    parseInlines(se, runesToString(runes, i + 2, end))
                    parent.addChild(se)
                    i = end + 2; continue
                }
            }

            // Italic *text*
            if (ch == r'*') {
                var end = i + 1
                while (end < runes.size && runes[end] != r'*') { end++ }
                if (end < runes.size && end > i + 1) {
                    let em = makeEmphasis()
                    parseInlines(em, runesToString(runes, i + 1, end))
                    parent.addChild(em)
                    i = end + 1; continue
                }
            }

            // Link [text](url)
            if (ch == r'[') {
                var te = i + 1
                while (te < runes.size && runes[te] != r']') { te++ }
                if (te < runes.size && te + 1 < runes.size && runes[te + 1] == r'(') {
                    var ue = te + 2
                    while (ue < runes.size && runes[ue] != r')') { ue++ }
                    if (ue < runes.size) {
                        let link = makeLink(runesToString(runes, te + 2, ue), "")
                        parseInlines(link, runesToString(runes, i + 1, te))
                        parent.addChild(link)
                        i = ue + 1; continue
                    }
                }
            }

            parent.addChild(makeText(String(ch)))
            i++
        }
    }

    // Helpers
    private func toRuneList(s: String): ArrayList<Rune> {
        let list = ArrayList<Rune>()
        for (r in s.runes()) { list.add(r) }
        list
    }

    private func runesToString(runes: ArrayList<Rune>, start: Int64, end: Int64): String {
        var result = ""
        for (i in start..end) { result = result + String(runes[i]) }
        result
    }

    private func getHeadingLevel(line: String): Int64 {
        var count: Int64 = 0
        for (r in line.runes()) {
            if (r == r'#') { count++ } else { break }
        }
        if (count > 0 && count <= 6 && Int64(line.size) > count && runeAt(line, count) == r' ') { count } else { 0 }
    }

    private func extractHeadingText(line: String, level: Int64): String {
        let runes = toRuneList(line)
        runesToString(runes, level + 1, runes.size)
    }

    private func runeAt(s: String, idx: Int64): Rune {
        let runes = toRuneList(s)
        if (idx < runes.size) { runes[idx] } else { r' ' }
    }

    private func isThematicBreak(line: String): Bool {
        let t = line.trimStart().trimEnd()
        if (t.size < 3) { return false }
        let first = runeAt(t, 0)
        if (first != r'-' && first != r'*' && first != r'_') { return false }
        for (r in t.runes()) {
            if (r != first && r != r' ') { return false }
        }
        true
    }
}

// 辅助：从 rune 位置获取子串
func substringFrom(s: String, start: Int64): String {
    var result = ""
    var idx: Int64 = 0
    for (r in s.runes()) {
        if (idx >= start) { result = result + String(r) }
        idx++
    }
    result
}
