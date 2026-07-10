// UpdatePath.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.UpdatePath
// 模块: bouncycastle::mls::codec

use bouncycastle::mls::TreeKEM::LeafNode
use std::collection
use std::io

class UpdatePath {

    public func getLeafNode(): LeafNode {
    return leaf_node
    }

    public func getNodes(): UpdatePathNode {
    return nodes
    }

    public func clone(): UpdatePath {
    return UpdatePath(leaf_node, nodes)
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.write(leaf_node)
    stream.writeList(nodes)
    }

}