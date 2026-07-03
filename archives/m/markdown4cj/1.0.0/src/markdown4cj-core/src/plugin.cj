package markdown4cj_core

import std.collection.ArrayList
import markdown4cj_parser.parser.{AstNode, MarkdownParser}

public interface MarkdownPlugin {
    func configureRegistry(registry: PluginRegistry): Unit
    func configureParser(builder: ParserBuilder): Unit
    func configureTheme(builder: ThemeBuilder): Unit
    func configureConfiguration(builder: ConfigurationBuilder): Unit
    func configureVisitor(builder: VisitorBuilder): Unit
    func configureSpansFactory(builder: SpansFactoryBuilder): Unit
    func processMarkdown(text: String): String
    func beforeRender(root: AstNode): Unit
    func afterRender(root: AstNode, visitor: MarkdownVisitor): Unit
}

public interface PluginRegistry {
    func requirePlugin(name: String): MarkdownPlugin
    func hasPlugin(name: String): Bool
}

public class ParserBuilder {
    var extensions: ArrayList<MarkdownParser>
    public init() { this.extensions = ArrayList<MarkdownParser>() }
    public func addExtension(parser: MarkdownParser): Unit { extensions.add(parser) }
}

public class ThemeBuilder {
    public var headingSizes: ArrayList<Int64>
    public init() { this.headingSizes = ArrayList<Int64>() }
}

public class ConfigurationBuilder {
    public var fallbackToRawInput: Bool = true
    public init() {}
}

public class VisitorBuilder {
    var blockHandler: BlockHandler
    public init() { this.blockHandler = BlockHandler() }
}

public class SpansFactoryBuilder {
    public init() {}
}

public class BlockHandler {
    public init() {}
    public func blockStart(visitor: MarkdownVisitor, node: AstNode): Unit {}
    public func blockEnd(visitor: MarkdownVisitor, node: AstNode): Unit {}
}
