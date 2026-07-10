// NodeType.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.NodeType
// 模块: bouncycastle::mls::codec

use std::io

class NodeType {

    public func writeTo(stream: MLSOutputStream) {
    stream.write(value)
    }

}