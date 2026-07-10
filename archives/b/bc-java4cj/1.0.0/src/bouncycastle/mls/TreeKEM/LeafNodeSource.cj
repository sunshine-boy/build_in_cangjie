// LeafNodeSource.cj — 自动翻译
// 源: org.bouncycastle.mls.TreeKEM.LeafNodeSource
// 模块: bouncycastle::mls::TreeKEM

use bouncycastle::mls::codec::MLSInputStream
use bouncycastle::mls::codec::MLSOutputStream
use std::io

class LeafNodeSource {

    public func writeTo(stream: MLSOutputStream) {
    stream.write(value)
    }

}