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
            
            if (isThematicBreak(line)) {
                doc.addChild(makeThematicBreak())
                i++
                continue
            }
            
            let hLevel = getHeadingLevel(line)
            if (hLevel > 0) {
                let hText = getHeadingText(line, hLevel)
                let h = makeHeading(hLevel)
                parseInlines(h, hText)
                doc.addChild(h)
                i++
                continue
            }
            
            if (line.startsWith("```")) {
                let info = getFenceInfo(line)
                i++
                var codeLines = ArrayList<String>()
                while (i < lines.size && !lines[i].trimStart().startsWith("```")) {
                    codeLines.add(lines[i])
                    i++
                }
                if (i < lines.size) { i++ }
                var code = ""
                for (j in 0..codeLines.size) {
                    if (j > 0) { code = code + "\n" }
                    code = code + codeLines[j]
                }
                doc.addChild(makeFencedCodeBlock(info, code))
                continue
            }
            
            if (line == "") {
                i++
                continue
            }
            
            if (line.startsWith("> ")) {
                let bq = makeBlockQuote()
                let qp = makeParagraph()
                parseInlines(qp, substringFrom(line, 2))
                bq.addChild(qp)
                doc.addChild(bq)
                i++
                continue
            }
            
            if (line.startsWith("- ")) {
                let list = makeBulletList()
                while (i < lines.size) {
                    let l = lines[i]
                    if (!l.startsWith("- ")) { break }
                    let itemText = substringFrom(l, 2)
                    let li = makeListItem()
                    let lp = makeParagraph()
                    parseInlines(lp, itemText)
                    li.addChild(lp)
                    list.addChild(li)
                    i++
                }
                doc.addChild(list)
                continue
            }
            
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
        
        // Use rune-based parsing for inline elements
        let runes = text.runes()
        var runeList = ArrayList<Rune>()
        for (r in runes) {
            runeList.add(r)
        }
        
        var i: Int64 = 0
        while (i < runeList.size) {
            let ch = runeList[i]
            
            // Inline code
            if (ch == r'`') {
                var end = i + 1
                while (end < runeList.size && runeList[end] != r'`') { end++ }
                if (end < runeList.size) {
                    var codeText = ""
                    for (j in (i+1)..end) {
                        codeText = codeText + String(runeList[j])
                    }
                    parent.addChild(makeCodeInline(codeText))
                    i = end + 1
                    continue
                }
            }
            
            // Bold **text**
            if (i + 1 < runeList.size && ch == r'*' && runeList[i + 1] == r'*') {
                var end = i + 2
                while (end < runeList.size - 1 && !(runeList[end] == r'*' && runeList[end + 1] == r'*')) { end++ }
                if (end < runeList.size - 1) {
                    var boldText = ""
                    for (j in (i+2)..end) {
                        boldText = boldText + String(runeList[j])
                    }
                    let se = makeStrongEmphasis()
                    parseInlines(se, boldText)
                    parent.addChild(se)
                    i = end + 2
                    continue
                }
            }
            
            // Italic *text*
            if (ch == r'*') {
                var end = i + 1
                while (end < runeList.size && runeList[end] != r'*') { end++ }
                if (end < runeList.size && end > i + 1) {
                    var emText = ""
                    for (j in (i+1)..end) {
                        emText = emText + String(runeList[j])
                    }
                    let em = makeEmphasis()
                    parseInlines(em, emText)
                    parent.addChild(em)
                    i = end + 1
                    continue
                }
            }
            
            // Link [text](url)
            if (ch == r'[') {
                var textEnd = i + 1
                while (textEnd < runeList.size && runeList[textEnd] != r']') { textEnd++ }
                if (textEnd < runeList.size && textEnd + 1 < runeList.size && runeList[textEnd + 1] == r'(') {
                    var urlEnd = textEnd + 2
                    while (urlEnd < runeList.size && runeList[urlEnd] != r')') { urlEnd++ }
                    if (urlEnd < runeList.size) {
                        var linkText = ""
                        for (j in (i+1)..textEnd) {
                            linkText = linkText + String(runeList[j])
                        }
                        var url = ""
                        for (j in (textEnd+2)..urlEnd) {
                            url = url + String(runeList[j])
                        }
                        let link = makeLink(url, "")
                        parseInlines(link, linkText)
                        parent.addChild(link)
                        i = urlEnd + 1
                        continue
                    }
                }
            }
            
            // Regular text character
            parent.addChild(makeText(String(ch)))
            i++
        }
    }
    
    private func isThematicBreak(line: String): Bool {
        let t = line.trimStart().trimEnd()
        if (t.size < 3) { return false }
        var first: Rune = r' '
        var foundFirst = false
        for (ch in t.runes()) {
            if (ch == r' ') { continue }
            if (!foundFirst) {
                first = ch
                foundFirst = true
                if (first != r'-' && first != r'*' && first != r'_') { return false }
            } else {
                if (ch != first) { return false }
            }
        }
        foundFirst
    }
    
    private func getHeadingLevel(line: String): Int64 {
        var count: Int64 = 0
        for (ch in line.runes()) {
            if (ch == r'#') { count++ }
            else { break }
        }
        if (count > 0 && count <= 6) { count }
        else { 0 }
    }
    
    private func getHeadingText(line: String, level: Int64): String {
        var result = ""
        var idx: Int64 = 0
        for (ch in line.runes()) {
            if (idx < level) { idx++; continue }
            result = result + String(ch)
        }
        result.trimStart().trimEnd()
    }
    
    private func getFenceInfo(line: String): String {
        var result = ""
        var pastFence = false
        var fenceCount: Int64 = 0
        for (ch in line.runes()) {
            if (!pastFence) {
                if (ch == r'`') { fenceCount++ }
                else { pastFence = true }
                if (fenceCount >= 3) { pastFence = true }
                continue
            }
            result = result + String(ch)
        }
        result.trimStart().trimEnd()
    }
}

// Helper: get substring starting from index (using runes)
private func substringFrom(s: String, start: Int64): String {
    var result = ""
    var idx: Int64 = 0
    for (r in s.runes()) {
        if (idx >= start) {
            result = result + String(r)
        }
        idx++
    }
    result
}
