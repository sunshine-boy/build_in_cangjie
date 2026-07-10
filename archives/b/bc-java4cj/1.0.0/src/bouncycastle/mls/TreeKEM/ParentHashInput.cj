// ParentHashInput.cj — 自动翻译
// 源: org.bouncycastle.mls.TreeKEM.ParentHashInput
// 模块: bouncycastle::mls::TreeKEM

use bouncycastle::mls::codec::MLSInputStream
use bouncycastle::mls::codec::MLSOutputStream
use std::io

class ParentHashInput {

    public func writeTo(stream: MLSOutputStream) {
    stream.writeOpaque(encryptionKey)
    stream.writeOpaque(parentHash)
    stream.writeOpaque(originalSiblingTreeHash)
    }

}