package markdown4cj_ext_tasklist

import markdown4cj_core.{AbstractMarkdownPlugin, VisitorBuilder}
import std.collection.ArrayList

// TaskListPlugin — 移植自 TaskListPlugin.java
public class TaskListPlugin <: AbstractMarkdownPlugin {
    public init() {}
    
    public override func processMarkdown(text: String): String {
        // 将 - [ ] 和 - [x] 转换为可读的列表标记
        processTaskLists(text)
    }
    
    func processTaskLists(text: String): String {
        let lines = text.split("\n")
        var result = ""
        for (i in 0..lines.size) {
            let line = lines[i]
            let trimmed = line.trimStart()
            if (trimmed.startsWith("- [ ] ") || trimmed.startsWith("- [x] ") || trimmed.startsWith("- [X] ")) {
                let checked = trimmed.startsWith("- [x] ") || trimmed.startsWith("- [X] ")
                // 提取任务文本
                let contentStart: Int64 = 6  // skip "- [ ] " or "- [x] "
                var indent = line.size - trimmed.size
                var content = ""
                var idx: Int64 = 0
                for (r in line.runes()) {
                    if (idx >= contentStart + indent) {
                        content = content + String(r)
                    }
                    idx++
                }
                var indentStr = ""
                for (_ in 0..indent) { indentStr = indentStr + "  " }
                if (checked) {
                    result = result + indentStr + "☑ " + content + "\n"
                } else {
                    result = result + indentStr + "☐ " + content + "\n"
                }
            } else {
                result = result + line
                if (i + 1 < lines.size) { result = result + "\n" }
            }
        }
        result
    }

    public override func configureVisitor(builder: VisitorBuilder): Unit {
        // 任务列表节点处理已在 processMarkdown 中完成
    }
}
