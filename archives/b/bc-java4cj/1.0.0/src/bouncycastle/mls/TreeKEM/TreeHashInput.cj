// TreeHashInput.cj — 自动翻译
// 源: org.bouncycastle.mls.TreeKEM.TreeHashInput
// 模块: bouncycastle::mls::TreeKEM

use bouncycastle::mls::codec::MLSInputStream
use bouncycastle::mls::codec::MLSOutputStream
use bouncycastle::mls::codec::NodeType
use std::io

class TreeHashInput {

    static public func forLeafNode(leafNode: LeafNodeHashInput): TreeHashInput {
    return TreeHashInput(NodeType.leaf, leafNode, null)
    }

    static public func forParentNode(parentNode: ParentNodeHashInput): TreeHashInput {
    return TreeHashInput(NodeType.parent, null, parentNode)
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.write(nodeType)
    match (nodeType)        {
        case leaf:
            stream.write(leafNode);
            break;
        case parent:
            stream.write(parentNode) {
    }
    }

}