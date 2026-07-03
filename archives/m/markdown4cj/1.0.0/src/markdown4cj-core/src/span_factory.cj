package markdown4cj_core

import std.collection.ArrayList
import markdown4cj_parser.parser.{AstNode, NodeType}

public interface SpanFactory {
    func getSpans(configuration: MarkdownConfiguration, renderProps: RenderProps, node: AstNode): Array<Any>
}

public class MarkdownSpansFactory {
    var nodeTypeArr: ArrayList<NodeType>
    var factoryArr: ArrayList<SpanFactory>

    public init() {
        this.nodeTypeArr = ArrayList<NodeType>()
        this.factoryArr = ArrayList<SpanFactory>()
    }

    public func setFactory(nodeType: NodeType, factory: SpanFactory): Unit {
        nodeTypeArr.add(nodeType)
        factoryArr.add(factory)
    }

    public func getFactory(nodeType: NodeType): Option<SpanFactory> {
        var result: Option<SpanFactory> = None
        for (i in 0..nodeTypeArr.size) {
            if (sameNodeType(nodeTypeArr[i], nodeType)) { result = Some(factoryArr[i]) }
        }
        result
    }
    
    func sameNodeType(a: NodeType, b: NodeType): Bool {
        match (a) {
            case NodeType.Document => match (b) { case NodeType.Document => true; case _ => false }
            case NodeType.Paragraph => match (b) { case NodeType.Paragraph => true; case _ => false }
            case NodeType.Heading => match (b) { case NodeType.Heading => true; case _ => false }
            case NodeType.Text => match (b) { case NodeType.Text => true; case _ => false }
            case _ => false
        }
    }
}

class FallbackSpanFactory <: SpanFactory {
    public init() {}
    public func getSpans(cfg: MarkdownConfiguration, rp: RenderProps, node: AstNode): Array<Any> { [] }
}
