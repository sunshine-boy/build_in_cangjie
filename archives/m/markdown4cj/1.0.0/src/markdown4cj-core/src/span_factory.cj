package markdown4cj_core

import markdown4cj_parser.parser.{AstNode, NodeType}

// Span 工厂 — 为 AST 节点创建样式标记
public interface SpanFactory {
    func getSpans(configuration: MarkdownConfiguration, renderProps: RenderProps, node: AstNode): Array<Any>
}

// Span 工厂注册中心 — 移植自 MarkwonSpansFactory.java
public class MarkdownSpansFactory {
    var factoryMap: HashMap<NodeType, SpanFactory>
    
    public init() {
        this.factoryMap = HashMap<NodeType, SpanFactory>()
    }
    
    public func setFactory(nodeType: NodeType, factory: SpanFactory): Unit {
        factoryMap.put(nodeType, factory)
    }
    
    public func getFactory(nodeType: NodeType): SpanFactory? {
        if (factoryMap.containsKey(nodeType)) {
            return factoryMap.get(nodeType)
        }
        return nil
    }
    
    public func requireFactory(nodeType: NodeType): SpanFactory {
        match (getFactory(nodeType)) {
            case Some(f) => f
            case None => {
                throw Exception("No SpanFactory registered for: " + nodeType.toString())
            }
        }
    }
}
