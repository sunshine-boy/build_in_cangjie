package markdown4cj_editor

import markdown4cj_core.{MarkdownPlugin, AbstractMarkdownPlugin, MarkdownVisitor, SpannableBuilder}
import markdown4cj_parser.parser.{AstNode, NodeType}

// MarkwonEditor — 移植自 MarkwonEditor.java
public class MarkwonEditor {
    var plugins: ArrayList<MarkdownPlugin>
    
    public init() {
        this.plugins = ArrayList<MarkdownPlugin>()
    }
}

// EditHandler — 移植自 EditHandler.java
public interface EditHandler {
    func handleEdit(text: String, selectionStart: Int64, selectionEnd: Int64): EditResult
}

public class EditResult {
    public var text: String
    public var cursor: Int64
    
    public init(text: String, cursor: Int64) {
        this.text = text
        this.cursor = cursor
    }
}

// 加粗编辑处理器
public class BoldEditHandler <: EditHandler {
    public init() {}
    public func handleEdit(text: String, selectionStart: Int64, selectionEnd: Int64): EditResult {
        EditResult(text: "**" + text + "**", cursor: selectionStart + 2)
    }
}

// 斜体编辑处理器
public class ItalicEditHandler <: EditHandler {
    public init() {}
    public func handleEdit(text: String, selectionStart: Int64, selectionEnd: Int64): EditResult {
        EditResult(text: "*" + text + "*", cursor: selectionStart + 1)
    }
}

// 链接编辑处理器
public class LinkEditHandler <: EditHandler {
    public init() {}
    public func handleEdit(text: String, selectionStart: Int64, selectionEnd: Int64): EditResult {
        EditResult(text: "[" + text + "](url)", cursor: selectionStart + 1)
    }
}

// 标题编辑处理器
public class HeadingEditHandler <: EditHandler {
    public init() {}
    public func handleEdit(text: String, selectionStart: Int64, selectionEnd: Int64): EditResult {
        EditResult(text: "# " + text, cursor: selectionStart + 2)
    }
}

// 代码编辑处理器
public class CodeEditHandler <: EditHandler {
    public init() {}
    public func handleEdit(text: String, selectionStart: Int64, selectionEnd: Int64): EditResult {
        EditResult(text: "`" + text + "`", cursor: selectionStart + 1)
    }
}

// 引用块编辑处理器
public class BlockQuoteEditHandler <: EditHandler {
    public init() {}
    public func handleEdit(text: String, selectionStart: Int64, selectionEnd: Int64): EditResult {
        EditResult(text: "> " + text, cursor: selectionStart + 2)
    }
}

// 删除线编辑处理器
public class StrikethroughEditHandler <: EditHandler {
    public init() {}
    public func handleEdit(text: String, selectionStart: Int64, selectionEnd: Int64): EditResult {
        EditResult(text: "~~" + text + "~~", cursor: selectionStart + 2)
    }
}
