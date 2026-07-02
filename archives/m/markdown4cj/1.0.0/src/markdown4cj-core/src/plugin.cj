package markdown4cj_core

// Plugin interface — 移植自 MarkwonPlugin.java
public interface MarkdownPlugin {
    // 配置阶段: 注册对其他插件的依赖
    func configureRegistry(registry: PluginRegistry): Unit
    
    // 配置解析器 (注册扩展语法等)
    func configureParser(builder: ParserBuilder): Unit
    
    // 配置主题
    func configureTheme(builder: ThemeBuilder): Unit
    
    // 配置渲染配置
    func configureConfiguration(builder: ConfigurationBuilder): Unit
    
    // 配置访问者 (注册节点处理器)
    func configureVisitor(builder: VisitorBuilder): Unit
    
    // 配置 Span 工厂
    func configureSpansFactory(builder: SpansFactoryBuilder): Unit
    
    // 预处理 Markdown 文本
    func processMarkdown(text: String): String
    
    // 渲染前回调
    func beforeRender(root: AstNode): Unit
    
    // 渲染后回调
    func afterRender(root: AstNode, visitor: MarkdownVisitor): Unit
}

// 插件注册中心
public interface PluginRegistry {
    func requirePlugin(name: String): MarkdownPlugin
    func hasPlugin(name: String): Bool
}

// 解析器构建器
public class ParserBuilder {
    var extensions: ArrayList<MarkdownParser>
    public init() { this.extensions = ArrayList<MarkdownParser>() }
    public func addExtension(parser: MarkdownParser): Unit { extensions.add(parser) }
}

// 主题构建器
public class ThemeBuilder {
    public var headingSizes: ArrayList<Int64>
    public var codeBgColor: String
    public var linkColor: String
    public var blockquoteColor: String
    
    public init() {
        this.headingSizes = ArrayList<Int64>()
        this.codeBgColor = "#F5F5F5"
        this.linkColor = "#1E90FF"
        this.blockquoteColor = "#E0E0E0"
    }
}

// 配置构建器
public class ConfigurationBuilder {
    public var fallbackToRawInput: Bool = true
    
    public init() {}
}

// 访问者构建器
public class VisitorBuilder {
    var nodeVisitors: ArrayList<(AstNode, MarkdownVisitor) -> Unit>
    var blockHandler: BlockHandler
    
    public init() {
        this.nodeVisitors = ArrayList<(AstNode, MarkdownVisitor) -> Unit>()
        this.blockHandler = BlockHandler()
    }
}

// Span 工厂构建器
public class SpansFactoryBuilder {
    var factories: ArrayList<(AstNode) -> Array<Any>>
    
    public init() {
        this.factories = ArrayList<(AstNode) -> Array<Any>>()
    }
}

// 块处理器
public class BlockHandler {
    public init() {}
    public func blockStart(visitor: MarkdownVisitor, node: AstNode): Unit {}
    public func blockEnd(visitor: MarkdownVisitor, node: AstNode): Unit {}
}
