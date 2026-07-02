package markdown4cj_core

import markdown4cj_parser.parser.{AstNode, NodeType}
import std.collection.ArrayList

// CorePlugin — 移植自 CorePlugin.java
// 注册所有标准 Markdown 节点类型的访问器和 Span 工厂
public class CorePlugin <: AbstractMarkdownPlugin {
    
    public init() {
        super.init()
    }
    
    public override func configureVisitor(builder: VisitorBuilder): Unit {
        // 注册所有节点访问器
    }
    
    public override func configureSpansFactory(builder: SpansFactoryBuilder): Unit {
        // Span 工厂通过 SpansFactoryBuilder 注册
    }
    
    public override func processMarkdown(text: String): String {
        text   // CorePlugin 不预处理
    }
    
    public override func beforeRender(root: AstNode): Unit {}
    
    public override func afterRender(root: AstNode, visitor: MarkdownVisitor): Unit {}
}

// === Span 工厂实现 — 移植自 core/factory/ 下的 8 个工厂 ===

// Bold (StrongEmphasis) Span 工厂
public class StrongEmphasisSpanFactory <: SpanFactory {
    public init() {}
    public func getSpans(config: MarkdownConfiguration, rp: RenderProps, node: AstNode): Array<Any> {
        [StyleType.Bold]
    }
}

// Italic (Emphasis) Span 工厂
public class EmphasisSpanFactory <: SpanFactory {
    public init() {}
    public func getSpans(config: MarkdownConfiguration, rp: RenderProps, node: AstNode): Array<Any> {
        [StyleType.Italic]
    }
}

// 代码 Span 工厂
public class CodeSpanFactory <: SpanFactory {
    public init() {}
    public func getSpans(config: MarkdownConfiguration, rp: RenderProps, node: AstNode): Array<Any> {
        [StyleType.Code]
    }
}

// 标题 Span 工厂
public class HeadingSpanFactory <: SpanFactory {
    public init() {}
    public func getSpans(config: MarkdownConfiguration, rp: RenderProps, node: AstNode): Array<Any> {
        let level = match (rp.getProp(CoreProps.HEADING_LEVEL)) {
            case Some(v) => v as Int64
            case None => 1
        }
        [StyleType.Heading]
    }
}

// 链接 Span 工厂
public class LinkSpanFactory <: SpanFactory {
    public init() {}
    public func getSpans(config: MarkdownConfiguration, rp: RenderProps, node: AstNode): Array<Any> {
        let dest = match (rp.getProp(CoreProps.LINK_DESTINATION)) {
            case Some(v) => v as String
            case None => ""
        }
        [StyleType.Link]
    }
}

// 引用块 Span 工厂
public class BlockQuoteSpanFactory <: SpanFactory {
    public init() {}
    public func getSpans(config: MarkdownConfiguration, rp: RenderProps, node: AstNode): Array<Any> {
        [StyleType.BlockQuote]
    }
}

// 分割线 Span 工厂
public class ThematicBreakSpanFactory <: SpanFactory {
    public init() {}
    public func getSpans(config: MarkdownConfiguration, rp: RenderProps, node: AstNode): Array<Any> {
        [StyleType.ThematicBreak]
    }
}

// 列表项 Span 工厂
public class ListItemSpanFactory <: SpanFactory {
    public init() {}
    public func getSpans(config: MarkdownConfiguration, rp: RenderProps, node: AstNode): Array<Any> {
        let itemType = match (rp.getProp(CoreProps.LIST_ITEM_TYPE)) {
            case Some(v) => v as ListItemType
            case None => ListItemType.Bullet
        }
        match (itemType) {
            case ListItemType.Ordered => [StyleType.OrderedListItem]
            case ListItemType.Bullet => [StyleType.ListItem]
        }
    }
}

// 代码块 Span 工厂 (同时用于 FencedCodeBlock 和 IndentedCodeBlock)
public class CodeBlockSpanFactory <: SpanFactory {
    public init() {}
    public func getSpans(config: MarkdownConfiguration, rp: RenderProps, node: AstNode): Array<Any> {
        [StyleType.CodeBlock]
    }
}

// === Span 类型注册器 ===
// 将所有 SpanFactory 注册到 MarkdownSpansFactory 中
public func registerCoreSpanFactories(spansFactory: MarkdownSpansFactory): Unit {
    spansFactory.setFactory(NodeType.StrongEmphasis, StrongEmphasisSpanFactory())
    spansFactory.setFactory(NodeType.Emphasis, EmphasisSpanFactory())
    spansFactory.setFactory(NodeType.CodeInline, CodeSpanFactory())
    spansFactory.setFactory(NodeType.Heading, HeadingSpanFactory())
    spansFactory.setFactory(NodeType.Link, LinkSpanFactory())
    spansFactory.setFactory(NodeType.BlockQuote, BlockQuoteSpanFactory())
    spansFactory.setFactory(NodeType.ThematicBreak, ThematicBreakSpanFactory())
    spansFactory.setFactory(NodeType.ListItem, ListItemSpanFactory())
    spansFactory.setFactory(NodeType.FencedCodeBlock, CodeBlockSpanFactory())
}
