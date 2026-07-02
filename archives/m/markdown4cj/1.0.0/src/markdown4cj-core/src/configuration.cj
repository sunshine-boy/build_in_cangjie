package markdown4cj_core

// Markdown 配置 — 移植自 MarkwonConfiguration.java
public class MarkdownConfiguration {
    public var spansFactory: MarkdownSpansFactory
    public var syntaxHighlight: SyntaxHighlighter
    public var linkResolver: LinkResolver
    public var imageDestinationProcessor: ImageDestProcessor
    public var fallbackToRawInputWhenEmpty: Bool
    
    public init() {
        this.spansFactory = MarkdownSpansFactory()
        this.syntaxHighlight = NoOpSyntaxHighlighter()
        this.linkResolver = DefaultLinkResolver()
        this.imageDestinationProcessor = DefaultImageDestProcessor()
        this.fallbackToRawInputWhenEmpty = true
    }
}

// Link 解析器 — 移植自 LinkResolver.java
public interface LinkResolver {
    func resolveLink(destination: String): String
}

public class DefaultLinkResolver <: LinkResolver {
    public init() {}
    public func resolveLink(destination: String): String { destination }
}

// 图片目标处理器 — 移植自 ImageDestinationProcessor.java
public interface ImageDestProcessor {
    func process(destination: String): String
}

public class DefaultImageDestProcessor <: ImageDestProcessor {
    public init() {}
    public func process(destination: String): String { destination }
}

// 语法高亮 — 移植自 SyntaxHighlight.java
public interface SyntaxHighlighter {
    func highlight(info: String, code: String): String
}

public class NoOpSyntaxHighlighter <: SyntaxHighlighter {
    public init() {}
    public func highlight(info: String, code: String): String { code }
}

// 渲染属性 — 移植自 RenderProps.java
public class RenderProps {
    var props: HashMap<String, Any>
    
    public init() {
        this.props = HashMap<String, Any>()
    }
    
    public func setProp(name: String, value: Any): Unit {
        props.put(name, value)
    }
    
    public func getProp(name: String): Any? {
        if (props.containsKey(name)) {
            return props.get(name)
        }
        return nil
    }
    
    public func clear(): Unit {
        props.clear()
    }
}
