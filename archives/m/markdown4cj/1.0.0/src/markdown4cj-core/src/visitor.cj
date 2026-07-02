package markdown4cj_core

import markdown4cj_parser.parser.{AstNode, NodeType}

// Markdown 访问者 — 移植自 MarkwonVisitor.java
public interface MarkdownVisitor {
    func visit(node: AstNode): Unit
    func visitChildren(node: AstNode): Unit
    func builder(): SpannableBuilder
    func configuration(): MarkdownConfiguration
    func renderProps(): RenderProps
    func length(): Int64
    func ensureNewLine(): Unit
    func forceNewLine(): Unit
    func setSpansForNode(node: AstNode, start: Int64): Unit
    func blockStart(node: AstNode): Unit
    func blockEnd(node: AstNode): Unit
}
