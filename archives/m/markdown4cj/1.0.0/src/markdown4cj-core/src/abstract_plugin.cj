package markdown4cj_core

import markdown4cj_parser.parser.{AstNode}

public abstract class AbstractMarkdownPlugin <: MarkdownPlugin {
    public init() {}
    public func configureRegistry(registry: PluginRegistry): Unit {}
    public open func configureParser(builder: ParserBuilder): Unit {}
    public open func configureTheme(builder: ThemeBuilder): Unit {}
    public open func configureConfiguration(builder: ConfigurationBuilder): Unit {}
    public open func configureVisitor(builder: VisitorBuilder): Unit {}
    public open func configureSpansFactory(builder: SpansFactoryBuilder): Unit {}
    public open func processMarkdown(text: String): String { text }
    public open func beforeRender(root: AstNode): Unit {}
    public open func afterRender(root: AstNode, visitor: MarkdownVisitor): Unit {}
}
