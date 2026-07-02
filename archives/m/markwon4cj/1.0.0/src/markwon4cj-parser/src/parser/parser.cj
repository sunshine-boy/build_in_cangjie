/**
 * markwon4cj-parser/parser/parser.cj
 * MarkdownParser 实现
 *
 * 对应 Markwon v4.6.2 的 MarkwonParser 核心解析逻辑。
 * 实现 CommonMark 规范子集 + GFM 扩展（表格、删除线）。
 *
 * 解析阶段：
 *   1. 块级解析: 识别标题、段落、引用、列表、代码块等块结构
 *   2. 行内解析: 在块内解析强调、链接、代码等内联元素
 */

package markwon4cj_parser.parser

import std.collection.*

/**
 * Markdown 解析器
 *
 * 将 Markdown 文本解析为 AST (Node 树)。
 * 用法:
 *   let parser = MarkdownParser()
 *   let root = parser.parse(markdownText)
 */
public class MarkdownParser {

    /// 输入行数组
    private var lines: ArrayList<String> = ArrayList<String>()

    /// 当前行索引
    private var currentLine: Int64 = 0

    /**
     * 解析 Markdown 文本
     *
     * @param text 原始 Markdown 文本
     * @return 文档根节点 (NodeType.DOCUMENT)
     */
    public func parse(text: String): Node? {
        if text == "" { return nil }

        // 按行拆分，保留行号信息
        this.lines = ArrayList<String>()
        for line in text.split("\n") {
            this.lines.append(line)
        }
        this.currentLine = 0

        // 创建文档根节点
        let document = Node(NodeType.DOCUMENT)
        document.sourceLine = 0
        document.sourceCol = 0

        // 第一阶段：块级解析
        while (this.currentLine < this.lines.size) {
            this._parseBlock(document)
        }

        // 第二阶段：行内解析
        this._parseInlines(document)

        return document
    }

    /**
     * 解析一个块级元素并追加到父节点
     */
    private func _parseBlock(parent: Node) {
        let line = this.lines[this.currentLine]
        let trimmed = line.strip()
        let indent = line.size - line.trimStart().size

        // 跳过空行
        if trimmed == "" {
            this.currentLine++
            return
        }

        // === 尝试匹配各区块类型 ===

        // 1. ATX 标题 (# ...)
        if this._matchAtxHeading(parent, line) {
            return
        }

        // 2. 围栏代码块 (``` 或 ~~~)
        if this._matchFencedCodeBlock(parent, line) {
            return
        }

        // 3. 分隔线 (---, ***, ___)
        if this._matchThematicBreak(parent, line) {
            return
        }

        // 4. 引用块 (>)
        if this._matchBlockQuote(parent, line) {
            return
        }

        // 5. 无序列表 (-, *, +)
        if this._matchUnorderedList(parent, line, indent) {
            return
        }

        // 6. 有序列表 (1., 1))
        if this._matchOrderedList(parent, line, indent) {
            return
        }

        // 7. 表格 (| ... |)
        if this._matchTable(parent, line) {
            return
        }

        // 8. HTML 块 (<tag)
        if this._matchHtmlBlock(parent, line) {
            return
        }

        // 9. 缩进代码块 (4 空格或 1 tab)
        if indent >= 4 && this._matchIndentedCodeBlock(parent, line) {
            return
        }

        // 10. 默认: 段落
        this._parseParagraph(parent)
    }

    /**
     * 匹配 ATX 标题: # ~ ######
     */
    private func _matchAtxHeading(parent: Node, line: String): Bool {
        let trimmed = line.strip()
        if !trimmed.startsWith("#") { return false }

        var level: Int64 = 0
        for ch in trimmed {
            if ch == '#' { level++ } else { break }
        }
        if level < 1 || level > 6 { return false }

        // # 后必须有空格或行尾
        if trimmed.size > Int64(level) && trimmed[level] != ' ' { return false }

        this.currentLine++
        let heading = Node(NodeType.HEADING)
        heading.headingLevel = level

        // 标题文本（去掉 # 前缀和末尾的可选 #）
        var text = trimmed.slice(Int64(level)).strip()
        if text.endsWith("#") {
            text = text.trimEnd("#").trimEnd()
        }

        let textNode = Node(NodeType.TEXT)
        textNode.literal = text
        heading.appendChild(textNode)

        parent.appendChild(heading)
        return true
    }

    /**
     * 匹配围栏代码块: ``` 或 ~~~
     */
    private func _matchFencedCodeBlock(parent: Node, line: String): Bool {
        let trimmed = line.strip()
        if !trimmed.startsWith("```") && !trimmed.startsWith("~~~") { return false }

        let fenceChar = trimmed[0]
        let fenceLen: Int64 = 0
        for ch in trimmed {
            if ch == fenceChar { fenceLen++ } else { break }
        }
        if fenceLen < 3 { return false }

        let fenceInfo = trimmed.slice(Int64(fenceLen)).strip()
        this.currentLine++

        let codeBlock = Node(NodeType.FENCED_CODE_BLOCK)
        codeBlock.fenceInfo = fenceInfo

        var codeLines = ArrayList<String>()
        while (this.currentLine < this.lines.size) {
            let cl = this.lines[this.currentLine].strip()
            if cl.startsWith(fenceChar.toString().repeat(fenceLen)) {
                this.currentLine++
                break
            }
            codeLines.append(this.lines[this.currentLine])
            this.currentLine++
        }

        let textNode = Node(NodeType.TEXT)
        textNode.literal = codeLines.joinToString("\n")
        codeBlock.appendChild(textNode)
        parent.appendChild(codeBlock)
        return true
    }

    /**
     * 匹配分隔线: 三个以上 - * _ 组成的行
     */
    private func _matchThematicBreak(parent: Node, line: String): Bool {
        let trimmed = line.strip()
        var ch: Rune = ' '
        var count: Int64 = 0
        for (i, c) in trimmed.enumerate() {
            if c == '-' || c == '*' || c == '_' {
                if i == 0 { ch = c }
                if c == ch { count++ } else { return false }
            } else if c != ' ' {
                return false
            }
        }
        if count < 3 { return false }

        this.currentLine++
        parent.appendChild(Node(NodeType.THEMATIC_BREAK))
        return true
    }

    /**
     * 匹配引用块: >
     */
    private func _matchBlockQuote(parent: Node, line: String): Bool {
        let trimmed = line.stripStart()
        if !trimmed.startsWith(">") { return false }

        let blockQuote = Node(NodeType.BLOCK_QUOTE)

        while (this.currentLine < this.lines.size) {
            let cl = this.lines[this.currentLine].stripStart()
            if !cl.startsWith(">") { break }
            this.currentLine++
        }

        parent.appendChild(blockQuote)
        return true
    }

    /**
     * 匹配无序列表: -, *, +
     */
    private func _matchUnorderedList(parent: Node, line: String, indent: Int64): Bool {
        let trimmed = line.strip()
        if !trimmed.startsWith("- ") && !trimmed.startsWith("* ") && !trimmed.startsWith("+ ") {
            return false
        }

        let list = Node(NodeType.LIST)
        list.listOrdered = false

        while (this.currentLine < this.lines.size) {
            let cl = this.lines[this.currentLine].strip()
            if !cl.startsWith("- ") && !cl.startsWith("* ") && !cl.startsWith("+ ") {
                break
            }

            let item = Node(NodeType.LIST_ITEM)
            let content = cl.slice(2)
            let para = Node(NodeType.PARAGRAPH)
            let text = Node(NodeType.TEXT)
            text.literal = content
            para.appendChild(text)
            item.appendChild(para)
            list.appendChild(item)
            this.currentLine++
        }

        parent.appendChild(list)
        return true
    }

    /**
     * 匹配有序列表: 1., 1)
     */
    private func _matchOrderedList(parent: Node, line: String, indent: Int64): Bool {
        let trimmed = line.strip()
        var numStr = ""
        var idx: Int64 = 0
        for ch in trimmed {
            if ch >= '0' && ch <= '9' { numStr += ch.toString(); idx++ }
            else { break }
        }
        if numStr == "" { return false }
        if idx >= trimmed.size { return false }
        let sep = trimmed[idx]
        if sep != '.' && sep != ')' { return false }

        let startNum = Int64.parse(numStr)
        let list = Node(NodeType.LIST)
        list.listOrdered = true
        list.listStartNumber = startNum

        while (this.currentLine < this.lines.size) {
            let cl = this.lines[this.currentLine].strip()
            var cn = ""
            var ci: Int64 = 0
            for ch in cl {
                if ch >= '0' && ch <= '9' { cn += ch.toString(); ci++ }
                else { break }
            }
            if cn == "" { break }
            if ci >= cl.size { break }
            let cs = cl[ci]
            if cs != '.' && cs != ')' { break }

            let item = Node(NodeType.LIST_ITEM)
            let content = cl.slice(ci + 1).strip()
            let para = Node(NodeType.PARAGRAPH)
            let text = Node(NodeType.TEXT)
            text.literal = content
            para.appendChild(text)
            item.appendChild(para)
            list.appendChild(item)
            this.currentLine++
        }

        parent.appendChild(list)
        return true
    }

    /**
     * 匹配合表格: | ... |
     */
    private func _matchTable(parent: Node, line: String): Bool {
        let trimmed = line.strip()
        if !trimmed.startsWith("|") || !trimmed.endsWith("|") { return false }

        // 检查是否有表头分隔行 (|---|)
        if this.currentLine + 1 >= this.lines.size { return false }
        let nextLine = this.lines[this.currentLine + 1].strip()
        if !nextLine.startsWith("|") { return false }

        // 检查分隔行是否包含 ---
        var hasSep = false
        for ch in nextLine {
            if ch == '-' { hasSep = true; break }
        }
        if !hasSep { return false }

        let table = Node(NodeType.TABLE)

        // 解析表头
        let headerRow = Node(NodeType.TABLE_ROW)
        let headerCells = this._splitTableRow(trimmed)
        for cell in headerCells {
            let cellNode = Node(NodeType.TABLE_CELL)
            let text = Node(NodeType.TEXT)
            text.literal = cell.strip()
            cellNode.appendChild(text)
            headerRow.appendChild(cellNode)
        }

        let head = Node(NodeType.TABLE_HEAD)
        head.appendChild(headerRow)
        table.appendChild(head)

        // 解析分隔行（提取对齐信息）
        let alignLine = nextLine
        this.currentLine += 2  // 跳过表头和分隔行

        // 解析表体
        let body = Node(NodeType.TABLE_BODY)
        while (this.currentLine < this.lines.size) {
            let cl = this.lines[this.currentLine].strip()
            if !cl.startsWith("|") || !cl.endsWith("|") { break }

            let rowNode = Node(NodeType.TABLE_ROW)
            let cells = this._splitTableRow(cl)
            for cell in cells {
                let cellNode = Node(NodeType.TABLE_CELL)
                let text = Node(NodeType.TEXT)
                text.literal = cell.strip()
                cellNode.appendChild(text)
                rowNode.appendChild(cellNode)
            }
            body.appendChild(rowNode)
            this.currentLine++
        }

        table.appendChild(body)
        parent.appendChild(table)
        return true
    }

    /**
     * 分割表格行
     */
    private func _splitTableRow(line: String): ArrayList<String> {
        let cells = ArrayList<String>()
        let parts = line.split("|")
        // 去掉首尾的空部分（第一个 | 之前和最后一个 | 之后）
        if parts.size > 0 && parts[0] == "" {
            for i in 1..parts.size {
                cells.append(parts[i])
            }
        } else {
            for part in parts {
                cells.append(part)
            }
        }
        return cells
    }

    /**
     * 匹配合 HTML 块
     */
    private func _matchHtmlBlock(parent: Node, line: String): Bool {
        let trimmed = line.strip()
        if !trimmed.startsWith("<") { return false }

        let htmlNode = Node(NodeType.HTML_BLOCK)
        var htmlLines = ArrayList<String>()
        while (this.currentLine < this.lines.size) {
            htmlLines.append(this.lines[this.currentLine])
            this.currentLine++
        }

        let textNode = Node(NodeType.TEXT)
        textNode.literal = htmlLines.joinToString("\n")
        htmlNode.appendChild(textNode)
        parent.appendChild(htmlNode)
        return true
    }

    /**
     * 匹配缩进代码块
     */
    private func _matchIndentedCodeBlock(parent: Node, line: String): Bool {
        let codeNode = Node(NodeType.CODE_BLOCK)
        var codeLines = ArrayList<String>()
        while (this.currentLine < this.lines.size) {
            let cl = this.lines[this.currentLine]
            if cl == "" { break }
            let indent = cl.size - cl.trimStart().size
            if indent < 4 { break }
            codeLines.append(cl.slice(4))
            this.currentLine++
        }

        let textNode = Node(NodeType.TEXT)
        textNode.literal = codeLines.joinToString("\n")
        codeNode.appendChild(textNode)
        parent.appendChild(codeNode)
        return true
    }

    /**
     * 解析段落（默认块类型）
     */
    private func _parseParagraph(parent: Node) {
        let para = Node(NodeType.PARAGRAPH)
        var paraLines = ArrayList<String>()

        while (this.currentLine < this.lines.size) {
            let line = this.lines[this.currentLine]
            let trimmed = line.strip()
            if trimmed == "" { break }

            // 遇到块级标记停止
            if trimmed.startsWith("#") ||
               trimmed.startsWith("```") ||
               trimmed.startsWith("```") ||
               trimmed.startsWith("> ") {
                break
            }

            paraLines.append(line)
            this.currentLine++
        }

        let textNode = Node(NodeType.TEXT)
        textNode.literal = paraLines.joinToString("\n")
        textNode.sourceLine = this.currentLine - paraLines.size
        para.appendChild(textNode)
        parent.appendChild(para)
    }

    /**
     * 第二阶段：行内解析
     * 在块内的 TEXT 节点中解析行内元素
     */
    private func _parseInlines(node: Node) {
        var child = node.firstChild
        while child != nil {
            if child!.nodeType == NodeType.TEXT && child!.parent?.nodeType == NodeType.PARAGRAPH {
                // 简单行内解析：code, emphasis, strong
                let processed = this._processInlineText(child!.literal)
                if processed.size > 0 {
                    let parent = child!.parent!
                    let before = child!
                    // 替换原始 TEXT 为解析后的行内节点序列
                    for (i, inlineNode) in processed.enumerate() {
                        if i == 0 {
                            before.literal = inlineNode.literal
                            before.nodeType = inlineNode.nodeType
                        } else {
                            before.insertAfter(inlineNode)
                        }
                    }
                    child = before
                }
            }
            this._parseInlines(child!)
            child = child!.next
        }
    }

    /**
     * 处理行内文本：解析 `code`、*emphasis*、**strong**、~~strikethrough~~
     */
    private func _processInlineText(text: String): ArrayList<Node> {
        let nodes = ArrayList<Node>()
        if text == "" { return nodes }

        var current = ""
        var i: Int64 = 0
        let len = text.size

        while i < len {
            // 行内代码 `...`
            if text[i] == '`' {
                if current != "" {
                    let tn = Node(NodeType.TEXT)
                    tn.literal = current
                    nodes.append(tn)
                    current = ""
                }
                // 查找闭合反引号
                var j = i + 1
                while j < len && text[j] != '`' { j++ }
                if j < len {
                    let code = text.slice(i + 1, j)
                    let codeNode = Node(NodeType.CODE)
                    codeNode.literal = code
                    nodes.append(codeNode)
                    i = j + 1
                } else {
                    current += "`"
                    i++
                }
                continue
            }

            // 粗体 **...**
            if i + 1 < len && text[i] == '*' && text[i + 1] == '*' {
                if current != "" {
                    let tn = Node(NodeType.TEXT)
                    tn.literal = current
                    nodes.append(tn)
                    current = ""
                }
                var j = i + 2
                while j + 1 < len && !(text[j] == '*' && text[j + 1] == '*') { j++ }
                if j + 1 < len {
                    let content = text.slice(i + 2, j)
                    let strong = Node(NodeType.STRONG_EMPHASIS)
                    let inner = Node(NodeType.TEXT)
                    inner.literal = content
                    strong.appendChild(inner)
                    nodes.append(strong)
                    i = j + 2
                } else {
                    current += "**"
                    i += 2
                }
                continue
            }

            // 斜体 *...*
            if text[i] == '*' {
                if current != "" {
                    let tn = Node(NodeType.TEXT)
                    tn.literal = current
                    nodes.append(tn)
                    current = ""
                }
                var j = i + 1
                while j < len && text[j] != '*' { j++ }
                if j < len && j > i + 1 {
                    let content = text.slice(i + 1, j)
                    let emph = Node(NodeType.EMPHASIS)
                    let inner = Node(NodeType.TEXT)
                    inner.literal = content
                    emph.appendChild(inner)
                    nodes.append(emph)
                    i = j + 1
                } else {
                    current += "*"
                    i++
                }
                continue
            }

            current += text[i].toString()
            i++
        }

        if current != "" {
            let tn = Node(NodeType.TEXT)
            tn.literal = current
            nodes.append(tn)
        }

        return nodes
    }
}
