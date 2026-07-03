package markdown4cj_core

import std.collection.ArrayList
import markdown4cj_parser.parser.{AstNode, NodeType, MarkdownParser}

func lastChar(s: String): Rune {
    var last: Rune = r' '
    for (r in s.runes()) { last = r }
    last
}

// MarkdownVisitor 实现
public class MarkdownVisitorImpl <: MarkdownVisitor {
    var spannableBuilder: SpannableBuilder
    var config: MarkdownConfiguration
    var _renderProps: RenderProps
    var blockHandler: BlockHandler
    var indent: Int64

    public init(config: MarkdownConfiguration, renderProps: RenderProps) {
        this.spannableBuilder = SpannableBuilder()
        this.config = config
        this._renderProps = renderProps
        this.blockHandler = BlockHandler()
        this.indent = 0
    }

    public func builder(): SpannableBuilder { spannableBuilder }
    public func configuration(): MarkdownConfiguration { config }
    public func renderProps(): RenderProps { _renderProps }
    public func length(): Int64 { spannableBuilder.length() }

    public func visit(node: AstNode): Unit {
        visitChildren(node)
    }

    public func visitChildren(node: AstNode): Unit {
        let children = node.getChildren()
        for (i in 0..children.size) {
            let child = children[i]
            match (child.nodeType) {
                case NodeType.Text =>
                    spannableBuilder.append(child.textValue)
                case NodeType.Heading =>
                    _renderProps.setProp("heading_level", child.intValue)
                    visitChildren(child)
                    spannableBuilder.append("\n")
                case NodeType.Paragraph =>
                    visitChildren(child)
                    spannableBuilder.append("\n")
                case NodeType.StrongEmphasis =>
                    let start = length()
                    visitChildren(child)
                    spannableBuilder.setSpan(start, length(), StyleType.Bold)
                case NodeType.Emphasis =>
                    let start = length()
                    visitChildren(child)
                    spannableBuilder.setSpan(start, length(), StyleType.Italic)
                case NodeType.CodeInline =>
                    spannableBuilder.append(child.textValue)
                    let start = length() - child.textValue.size
                    spannableBuilder.setSpan(start, length(), StyleType.Code)
                case NodeType.Link =>
                    _renderProps.setProp("link_destination", child.extraValue)
                    visitChildren(child)
                case NodeType.FencedCodeBlock =>
                    let highlighted = config.syntaxHighlight.highlight(child.extraValue, child.textValue)
                    spannableBuilder.append("\n")
                    spannableBuilder.append(highlighted)
                    spannableBuilder.append("\n")
                case NodeType.BulletList =>
                    visitChildren(child)
                case NodeType.ListItem =>
                    visitChildren(child)
                case NodeType.BlockQuote =>
                    visitChildren(child)
                case NodeType.ThematicBreak =>
                    spannableBuilder.append("---\n")
                case _ =>
                    visitChildren(child)
            }
        }
    }

    public func ensureNewLine(): Unit {
        let s = spannableBuilder.toString()
        if (s.size > 0 && lastChar(s) != r'\n') {
            spannableBuilder.append("\n")
        }
    }

    public func forceNewLine(): Unit {
        spannableBuilder.append("\n")
    }

    public func setSpansForNode(node: AstNode, start: Int64): Unit {
        let end = spannableBuilder.length()
        if (end <= start) { return }
    }

    public func hasNext(node: AstNode): Bool { false }
    public func blockStart(node: AstNode): Unit {}
    public func blockEnd(node: AstNode): Unit {}
    public func clear(): Unit {
        spannableBuilder.clear()
        _renderProps.clear()
    }
}

// Markdown 渲染引擎
public class MarkdownEngine {
    var config: MarkdownConfiguration
    var parser: MarkdownParser

    public init() {
        this.config = MarkdownConfiguration()
        this.parser = MarkdownParser()
    }

    public func build(): MarkdownEngine { this }

    public func parse(text: String): AstNode {
        parser.parse(text)
    }

    public func render(node: AstNode): SpannableBuilder {
        let renderProps = RenderProps()
        let visitor = MarkdownVisitorImpl(config, renderProps)
        visitor.visit(node)
        visitor.builder()
    }

    public func toMarkdown(text: String): SpannableBuilder {
        let root = parse(text)
        render(root)
    }
}
