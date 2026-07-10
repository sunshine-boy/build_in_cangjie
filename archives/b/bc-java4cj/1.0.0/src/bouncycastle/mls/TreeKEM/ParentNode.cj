// ParentNode.cj — 自动翻译
// 源: org.bouncycastle.mls.TreeKEM.ParentNode
// 模块: bouncycastle::mls::TreeKEM

use bouncycastle::mls::codec::MLSInputStream
use bouncycastle::mls::codec::MLSOutputStream
use std::collection
use std::io

class ParentNode {

    public func writeTo(stream: MLSOutputStream) {
    stream.writeOpaque(encryptionKey)
    stream.writeOpaque(parentHash)
    stream.writeList(unmerged_leaves)
    }

}