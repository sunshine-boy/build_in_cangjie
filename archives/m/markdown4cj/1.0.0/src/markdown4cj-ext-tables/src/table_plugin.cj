package markdown4cj_ext_tables

import markdown4cj_core.{AbstractMarkdownPlugin, VisitorBuilder}
import std.collection.ArrayList

// TablePlugin — 移植自 TablePlugin.java
public class TablePlugin <: AbstractMarkdownPlugin {
    public init() {}
    
    public override func processMarkdown(text: String): String {
        // 将 Markdown 表格语法转换为文本格式表格
        processTables(text)
    }
    
    func processTables(text: String): String {
        let lines = text.split("\n")
        var result = ""
        var i: Int64 = 0
        while (i < lines.size) {
            // 检测表格行: 包含 | 分隔符
            if (isTableRow(lines[i])) {
                var tableRows = ArrayList<String>()
                while (i < lines.size && isTableRow(lines[i])) {
                    tableRows.add(lines[i])
                    i++
                }
                if (tableRows.size >= 2) {
                    // 第一行是表头, 第二行是分隔符行
                    let headerRow = tableRows[0]
                    let separatorRow = tableRows[1]
                    let headerCells = splitTableRow(headerRow)
                    // 构建输出
                    for (c in headerCells) {
                        result = result + "| " + c.trimStart().trimEnd() + " "
                    }
                    result = result + "|\n"
                    // 数据行
                    for (j in 2..tableRows.size) {
                        let cells = splitTableRow(tableRows[j])
                        for (c in cells) {
                            result = result + "| " + c.trimStart().trimEnd() + " "
                        }
                        result = result + "|\n"
                    }
                    result = result + "\n"
                } else {
                    // 不足两行、原样输出
                    for (j in 0..tableRows.size) {
                        result = result + tableRows[j] + "\n"
                    }
                }
            } else {
                result = result + lines[i]
                if (i + 1 < lines.size) { result = result + "\n" }
                i++
            }
        }
        result
    }
    
    func isTableRow(line: String): Bool {
        let trimmed = line.trimStart().trimEnd()
        trimmed.startsWith("|") || trimmed.contains("|")
    }
    
    func splitTableRow(row: String): ArrayList<String> {
        let cells = ArrayList<String>()
        let parts = row.split("|")
        for (p in parts) {
            cells.add(p)
        }
        cells
    }

    public override func configureVisitor(builder: VisitorBuilder): Unit {
        // 表格节点处理已在 processMarkdown 中完成
    }
}
