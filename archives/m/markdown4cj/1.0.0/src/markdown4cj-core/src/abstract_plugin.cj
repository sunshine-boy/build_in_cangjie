package markdown4cj_core

import markdown4cj_parser.parser.{AstNode, NodeType}

// AbstractMarkdownPlugin — 移植自 AbstractMarkdownPlugin.java
public abstract class AbstractMarkdownPlugin <: MarkdownPlugin {
    
    public init() {}
    
    public func configureRegistry(registry: PluginRegistry): Unit {}
    public func configureParser(builder: ParserBuilder): Unit {}
    public func configureTheme(builder: ThemeBuilder): Unit {}
    public func configureConfiguration(builder: ConfigurationBuilder): Unit {}
    public func configureVisitor(builder: VisitorBuilder): Unit {}
    public func configureSpansFactory(builder: SpansFactoryBuilder): Unit {}
    public func processMarkdown(text: String): String { text }
    public func beforeRender(root: AstNode): Unit {}
    public func afterRender(root: AstNode, visitor: MarkdownVisitor): Unit {}
}
