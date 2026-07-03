package mustache4cj_parser.parser

import std.collection.ArrayList

// Mustache 模板解析器
public class MustacheParser {
    var begin: String
    var end: String
    
    public init() {
        this.begin = "{{"
        this.end = "}}"
    }
    
    public func parse(template: String): ArrayList<Token> {
        parseTokens(template, begin, end)
    }
    
    // 辅助：获取字符串的 rune 列表
    func toRuneList(s: String): ArrayList<Rune> {
        let list = ArrayList<Rune>()
        for (r in s.runes()) { list.add(r) }
        list
    }
    
    // 辅助：从 rune 列表构建子串
    func subFrom(runes: ArrayList<Rune>, start: Int64): String {
        var result = ""
        for (i in start..runes.size) { result = result + String(runes[i]) }
        result
    }
    
    func subRange(runes: ArrayList<Rune>, start: Int64, end: Int64): String {
        var result = ""
        for (i in start..end) { result = result + String(runes[i]) }
        result
    }
    
    // 辅助：查找 rune 子序列
    func indexOfRunes(runes: ArrayList<Rune>, search: ArrayList<Rune>, start: Int64): Int64 {
        if (start >= runes.size || search.size == 0) { return -1 }
        for (i in start..(runes.size - search.size + 1)) {
            var found = true
            for (j in 0..search.size) {
                if (runes[i + j] != search[j]) { found = false; break }
            }
            if (found) { return i }
        }
        -1
    }
    
    // 辅助：String 转 rune 列表
    func strToRunes(s: String): ArrayList<Rune> {
        let list = ArrayList<Rune>()
        for (r in s.runes()) { list.add(r) }
        list
    }
    
    func parseTokens(text: String, ob: String, cb: String): ArrayList<Token> {
        let tokens = ArrayList<Token>()
        let runes = toRuneList(text)
        let obRunes = strToRunes(ob)
        let cbRunes = strToRunes(cb)
        var i: Int64 = 0
        
        while (i < runes.size) {
            let tagStart = indexOfRunes(runes, obRunes, i)
            if (tagStart < 0) {
                if (i < runes.size) {
                    tokens.add(Token(TagType.Text, subFrom(runes, i)))
                }
                break
            }
            
            if (tagStart > i) {
                tokens.add(Token(TagType.Text, subRange(runes, i, tagStart)))
            }
            
            let tagContentStart = tagStart + obRunes.size
            let tagEnd = indexOfRunes(runes, cbRunes, tagContentStart)
            if (tagEnd < 0) {
                tokens.add(Token(TagType.Text, subFrom(runes, i)))
                break
            }
            
            let content = subRange(runes, tagContentStart, tagEnd)
            let tagContent = trimStr(content)
            let fullTag = subRange(runes, tagStart, tagEnd + cbRunes.size)
            
            if (tagContent == "") {
                tokens.add(Token(TagType.Text, fullTag))
                i = tagEnd + cbRunes.size
                continue
            }
            
            let contentRunes = toRuneList(tagContent)
            if (contentRunes.size == 0) {
                tokens.add(Token(TagType.Text, fullTag))
                i = tagEnd + cbRunes.size
                continue
            }
            
            let first = contentRunes[0]
            
            if (first == r'!') {
                let commentText = subFrom(contentRunes, 1).trimStart().trimEnd()
                tokens.add(Token(TagType.Comment, commentText))
            }
            else if (first == r'{' && contentRunes.size > 2 && contentRunes[contentRunes.size - 1] == r'}') {
                let name = subRange(contentRunes, 1, contentRunes.size - 1).trimStart().trimEnd()
                _addToken(tokens, TagType.UnescapedVariable, name, fullTag)
            }
            else if (first == r'&') {
                let name = subFrom(contentRunes, 1).trimStart().trimEnd()
                _addToken(tokens, TagType.UnescapedVariable, name, fullTag)
            }
            else if (first == r'#') {
                let name = subFrom(contentRunes, 1).trimStart().trimEnd()
                // 寻找结束标签 {{/name}}
                let closeTag = "{{/" + name + "}}"
                let closeRunes = strToRunes(closeTag)
                let closeIdx = indexOfRunes(runes, closeRunes, tagEnd)
                if (closeIdx >= 0) {
                    let innerText = subRange(runes, tagEnd + cbRunes.size, closeIdx)
                    let token = Token(TagType.Section, name)
                    token.children = parseTokens(innerText, ob, cb)
                    tokens.add(token)
                    i = closeIdx + closeRunes.size
                    continue
                } else {
                    tokens.add(Token(TagType.Text, fullTag))
                }
            }
            else if (first == r'^') {
                let name = subFrom(contentRunes, 1).trimStart().trimEnd()
                let closeTag = "{{/" + name + "}}"
                let closeRunes = strToRunes(closeTag)
                let closeIdx = indexOfRunes(runes, closeRunes, tagEnd)
                if (closeIdx >= 0) {
                    let innerText = subRange(runes, tagEnd + cbRunes.size, closeIdx)
                    let token = Token(TagType.InvertedSection, name)
                    token.children = parseTokens(innerText, ob, cb)
                    tokens.add(token)
                    i = closeIdx + closeRunes.size
                    continue
                } else {
                    tokens.add(Token(TagType.Text, fullTag))
                }
            }
            else if (first == r'>') {
                let name = subFrom(contentRunes, 1).trimStart().trimEnd()
                _addToken(tokens, TagType.Partial, name, fullTag)
            }
            else if (first == r'/') {
                tokens.add(Token(TagType.Text, fullTag))
            }
            else if (first == r'=') {
                let inner = subRange(contentRunes, 1, contentRunes.size - 1).trimStart().trimEnd()
                let spaceIdx = findSpace(inner)
                if (spaceIdx > 0) {
                    let newOb = strSubstring(inner, 0, spaceIdx).trimStart().trimEnd()
                    let newCb = strSubstringFrom(inner, spaceIdx).trimStart().trimEnd()
                    if (newOb.size > 0 && newCb.size > 0) {
                        tokens.add(Token(TagType.DelimiterChange, newOb + " " + newCb))
                    } else {
                        tokens.add(Token(TagType.Text, fullTag))
                    }
                } else {
                    tokens.add(Token(TagType.Text, fullTag))
                }
            }
            else {
                _addToken(tokens, TagType.Variable, tagContent, fullTag)
            }
            
            i = tagEnd + cbRunes.size
        }
        
        tokens
    }
    
    func _addToken(tokens: ArrayList<Token>, tagType: TagType, value: String, fullTag: String) {
        let token = Token(tagType, value)
        token.rawTag = fullTag
        tokens.add(token)
    }
    
    func trimStr(s: String): String {
        s.trimStart().trimEnd()
    }
    
    func findSpace(s: String): Int64 {
        var i: Int64 = 0
        for (r in s.runes()) {
            if (r == r' ') { return i }
            i++
        }
        -1
    }
    
    // 查找嵌套节结束
    func findNestedSectionEnd(runes: ArrayList<Rune>, cb: ArrayList<Rune>, 
                               tagName: ArrayList<Rune>, endTagName: ArrayList<Rune>,
                               searchPos: Int64, depth: Int64): Int64 {
        var d = depth
        var pos = searchPos
        let obRunes = strToRunes(begin)
        
        while (pos < runes.size) {
            let endIdx = indexOfRunes(runes, cb, pos)
            if (endIdx < 0) { return -1 }
            
            // 在 pos..endIdx 之间查找 #name 和 /name
            let segment = subRange(runes, pos, endIdx)
            let segRunes = toRuneList(segment)
            
            let obIdx = indexOfRunes(segRunes, obRunes, 0)
            if (obIdx >= 0) {
                let afterOb = subFrom(segRunes, obIdx + obRunes.size)
                let afterRunes = toRuneList(afterOb)
                
                let isStart = startsWithRunes(afterRunes, tagName, r'#')
                let isEnd = startsWithRunes(afterRunes, tagName, r'/')
                
                if (isEnd) {
                    d--
                    if (d == 0) { return endIdx }
                } else if (isStart) {
                    d++
                }
            }
            pos = endIdx + cb.size
        }
        -1
    }
    
    func startsWithRunes(runes: ArrayList<Rune>, tagName: ArrayList<Rune>, prefix: Rune): Bool {
        if (runes.size < 1 + tagName.size) { return false }
        if (runes[0] != prefix) { return false }
        for (i in 0..tagName.size) {
            if (runes[1 + i] != tagName[i]) { return false }
        }
        true
    }
    
    func findSectionEnd(runes: ArrayList<Rune>, cb: ArrayList<Rune>,
                         endTagName: ArrayList<Rune>, searchPos: Int64): Int64 {
        var pos = searchPos
        while (pos < runes.size) {
            let endIdx = indexOfRunes(runes, cb, pos)
            if (endIdx < 0) { return -1 }
            let segment = subRange(runes, pos, endIdx)
            let segRunes = toRuneList(segment)
            let obRunes = strToRunes(begin)
            let obIdx = indexOfRunes(segRunes, obRunes, 0)
            if (obIdx >= 0) {
                let afterOb = subFrom(segRunes, obIdx + obRunes.size)
                let afterRunes = toRuneList(afterOb)
                if (startsWithRunes(afterRunes, endTagName, r'/')) {
                    return endIdx
                }
            }
            pos = endIdx + cb.size
        }
        -1
    }


// Helper: String substring by rune positions
func strSubstring(s: String, start: Int64, end: Int64): String {
    let runes = toRuneList2(s)
    if (start >= runes.size) { return "" }
    let e = if (end > runes.size) { runes.size } else { end }
    var result = ""
    for (i in start..e) { result = result + String(runes[i]) }
    result
}

func strSubstringFrom(s: String, start: Int64): String {
    let runes = toRuneList2(s)
    if (start >= runes.size) { return "" }
    var result = ""
    for (i in start..runes.size) { result = result + String(runes[i]) }
    result
}

func toRuneList2(s: String): ArrayList<Rune> {
    let list = ArrayList<Rune>()
    for (r in s.runes()) { list.add(r) }
    list
}

}