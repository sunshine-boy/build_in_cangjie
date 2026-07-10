// OptionalNode.cj — 自动翻译
// 源: org.bouncycastle.mls.TreeKEM.OptionalNode
// 模块: bouncycastle::mls::TreeKEM

use bouncycastle::mls::codec::MLSInputStream
use bouncycastle::mls::codec::MLSOutputStream
use bouncycastle::mls::codec::NodeType
use std::io

class OptionalNode {

    static public func blankNode(): OptionalNode {
    return OptionalNode()
    }

    public func isBlank(): Bool {
    return node == null
    }

    public func isLeaf(): Bool {
    return !isBlank() && node.nodeType == NodeType.leaf
    }

    public func isParent(): Bool {
    return !isBlank() && node.nodeType == NodeType.parent
    }

    public func getLeafNode(): LeafNode {
    return node.leafNode
    }

    public func getParentNode(): ParentNode {
    return node.parentNode
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.writeOptional(node)
    }

}