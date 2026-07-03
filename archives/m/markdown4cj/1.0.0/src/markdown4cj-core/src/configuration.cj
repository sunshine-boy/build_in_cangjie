package markdown4cj_core

import std.collection.ArrayList

// 渲染属性
public class RenderProps {
    var keys: ArrayList<String>
    var values: ArrayList<Any>

    public init() {
        this.keys = ArrayList<String>()
        this.values = ArrayList<Any>()
    }

    public func setProp(name: String, value: Any): Unit {
        for (i in 0..keys.size) {
            if (keys[i] == name) { values[i] = value; return }
        }
        keys.add(name)
        values.add(value)
    }

    public func getProp(name: String): Option<Any> {
        for (i in 0..keys.size) {
            if (keys[i] == name) { return Some(values[i]) }
        }
        None
    }

    public func clear(): Unit {
        keys = ArrayList<String>()
        values = ArrayList<Any>()
    }
}

// Markdown 配置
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

public interface LinkResolver { func resolveLink(destination: String): String }
public class DefaultLinkResolver <: LinkResolver {
    public init() {}
    public func resolveLink(destination: String): String { destination }
}

public interface ImageDestProcessor { func process(destination: String): String }
public class DefaultImageDestProcessor <: ImageDestProcessor {
    public init() {}
    public func process(destination: String): String { destination }
}

public interface SyntaxHighlighter { func highlight(info: String, code: String): String }
public class NoOpSyntaxHighlighter <: SyntaxHighlighter {
    public init() {}
    public func highlight(info: String, code: String): String { code }
}
