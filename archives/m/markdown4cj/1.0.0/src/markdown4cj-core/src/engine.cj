package markdown4cj_core

import markdown4cj_parser.parser.{AstNode, NodeType}
import std.collection.ArrayList

// MarkdownVisitor 实现 — 移植自 MarkwonVisitorImpl.java
public class MarkdownVisitorImpl <: MarkdownVisitor {
    var spannableBuilder: SpannableBuilder
    var config: MarkdownConfiguration
    var renderProps: RenderProps
    var blockHandler: BlockHandler
    var nodeHandlers: HashMap<NodeType, (AstNode, MarkdownVisitor) -> Unit>
    var indent: Int64
    
    public init(config: MarkdownConfiguration, renderProps: RenderProps) {
        this.spannableBuilder = SpannableBuilder()
        this.config = config
        this.renderProps = renderProps
        this.blockHandler = BlockHandler()
        this.nodeHandlers = HashMap<NodeType, (AstNode, MarkdownVisitor) -> Unit>()
        this.indent = 0
        registerDefaultHandlers()
    }
    
    public func registerHandler(nodeType: NodeType, handler: (AstNode, MarkdownVisitor) -> Unit): Unit {
        nodeHandlers.put(nodeType, handler)
    }
    
    public func registerBlockHandler(handler: BlockHandler): Unit {
        this.blockHandler = handler
    }
    
    func registerDefaultHandlers(): Unit {
        // Text: 直接追加文字
        nodeHandlers.put(NodeType.Text, { node, visitor =>
            visitor.builder().append(node.textValue)
        })
        
        // Heading: 块开始 → 访问子节点 → 应用 Span → 块结束
        nodeHandlers.put(NodeType.Heading, { node, visitor =>
            visitor.blockStart(node)
            let start = visitor.length()
            visitor.renderProps().setProp(CoreProps.HEADING_LEVEL, node.intValue)
            visitor.visitChildren(node)
            visitor.setSpansForNode(node, start)
            visitor.ensureNewLine()
            visitor.forceNewLine()
            visitor.blockEnd(node)
        })
        
        // Paragraph
        nodeHandlers.put(NodeType.Paragraph, { node, visitor =>
            let start = visitor.length()
            visitor.visitChildren(node)
            visitor.setSpansForNode(node, start)
            visitor.ensureNewLine()
        })
        
        // StrongEmphasis (Bold)
        nodeHandlers.put(NodeType.StrongEmphasis, { node, visitor =>
            let start = visitor.length()
            visitor.visitChildren(node)
            visitor.setSpansForNode(node, start)
        })
        
        // Emphasis (Italic)
        nodeHandlers.put(NodeType.Emphasis, { node, visitor =>
            let start = visitor.length()
            visitor.visitChildren(node)
            visitor.setSpansForNode(node, start)
        })
        
        // CodeInline
        nodeHandlers.put(NodeType.CodeInline, { node, visitor =>
            let start = visitor.length()
            visitor.builder().append(node.textValue)
            visitor.setSpansForNode(node, start)
        })
        
        // Link
        nodeHandlers.put(NodeType.Link, { node, visitor =>
            let start = visitor.length()
            visitor.renderProps().setProp(CoreProps.LINK_DESTINATION, node.extraValue)
            visitor.visitChildren(node)
            visitor.setSpansForNode(node, start)
        })
        
        // FencedCodeBlock
        nodeHandlers.put(NodeType.FencedCodeBlock, { node, visitor =>
            visitor.blockStart(node)
            let start = visitor.length()
            let highlighted = visitor.configuration().syntaxHighlight.highlight(node.extraValue, node.textValue)
            visitor.builder().append("\n")
            visitor.builder().append(highlighted)
            visitor.ensureNewLine()
            visitor.setSpansForNode(node, start)
            visitor.blockEnd(node)
        })
        
        // ListItem
        nodeHandlers.put(NodeType.ListItem, { node, visitor =>
            let start = visitor.length()
            // 缩进
            for (_ in 0..indent) { visitor.builder().append("  ") }
            indent++
            visitor.visitChildren(node)
            indent--
            visitor.setSpansForNode(node, start)
            if (visitor.hasNext(node)) {
                visitor.ensureNewLine()
            }
        })
        
        // BulletList
        nodeHandlers.put(NodeType.BulletList, { node, visitor =>
            visitor.blockStart(node)
            visitor.renderProps().setProp(CoreProps.LIST_ITEM_TYPE, ListItemType.Bullet)
            visitor.visitChildren(node)
            visitor.blockEnd(node)
        })
        
        // BlockQuote
        nodeHandlers.put(NodeType.BlockQuote, { node, visitor =>
            visitor.blockStart(node)
            let start = visitor.length()
            visitor.visitChildren(node)
            visitor.setSpansForNode(node, start)
            visitor.blockEnd(node)
        })
        
        // ThematicBreak
        nodeHandlers.put(NodeType.ThematicBreak, { node, visitor =>
            visitor.blockStart(node)
            let start = visitor.length()
            visitor.builder().append("---")
            visitor.setSpansForNode(node, start)
            visitor.forceNewLine()
            visitor.blockEnd(node)
        })
    }
    
    public func visit(node: AstNode): Unit {
        if (nodeHandlers.containsKey(node.nodeType)) {
            match (nodeHandlers.get(node.nodeType)) {
                case Some(handler) => handler(node, this)
                case None => visitChildren(node)
            }
        } else {
            visitChildren(node)
        }
    }
    
    public func visitChildren(node: AstNode): Unit {
        let children = node.getChildren()
        for (i in 0..children.size) {
            visit(children[i])
        }
    }
    
    public func builder(): SpannableBuilder { spannableBuilder }
    public func configuration(): MarkdownConfiguration { config }
    public func renderProps(): RenderProps { renderProps }
    public func length(): Int64 { spannableBuilder.length() }
    
    public func ensureNewLine(): Unit {
        let s = spannableBuilder.toString()
        if (s.size > 0 && s[s.size - 1] != UInt8(r'\n')) {
            spannableBuilder.append("\n")
        }
    }
    
    public func forceNewLine(): Unit {
        spannableBuilder.append("\n")
    }
    
    public func setSpansForNode(node: AstNode, start: Int64): Unit {
        let end = spannableBuilder.length()
        if (end <= start) { return }
        let factory = config.spansFactory.getFactory(node.nodeType)
        match (factory) {
            case Some(f) => {
                let spans = f.getSpans(config, renderProps, node)
                for (i in 0..spans.length) {
                    match (spans[i]) {
                        case s: StyleType => spannableBuilder.setSpan(start, end, s)
                        case _ => ()
                    }
                }
            }
            case None => ()
        }
    }
    
    public func hasNext(node: AstNode): Bool {
        node.next != nil
    }
    
    public func blockStart(node: AstNode): Unit {
        ensureNewLine()
        blockHandler.blockStart(this, node)
    }
    
    public func blockEnd(node: AstNode): Unit {
        blockHandler.blockEnd(this, node)
    }
    
    public func clear(): Unit {
        spannableBuilder.clear()
        renderProps.clear()
    }
}

// Markdown 渲染引擎 — 移植自 MarkwonImpl.java / Markwon.java
public class MarkdownEngine {
    var config: MarkdownConfiguration
    var plugins: ArrayList<MarkdownPlugin>
    var parser: MarkdownParser
    
    public init() {
        this.config = MarkdownConfiguration()
        this.plugins = ArrayList<MarkdownPlugin>()
        this.parser = MarkdownParser()
    }
    
    public func usePlugin(plugin: MarkdownPlugin): Unit {
        plugins.add(plugin)
    }
    
    public func build(): MarkdownEngine {
        // 注册核心 Span 工厂
        registerCoreSpanFactories(config.spansFactory)
        // 遍历插件配置
        for (i in 0..plugins.size) {
            let plugin = plugins[i]
            // 简化插件配置流程
        }
        this
    }
    
    public func parse(text: String): AstNode {
        parser.parse(text)
    }
    
    public func render(node: AstNode): SpannableBuilder {
        let renderProps = RenderProps()
        let visitor = MarkdownVisitorImpl(config: config, renderProps: renderProps)
        visitor.visit(node)
        visitor.builder()
    }
    
    public func toMarkdown(text: String): SpannableBuilder {
        let root = parse(text)
        render(root)
    }
}
