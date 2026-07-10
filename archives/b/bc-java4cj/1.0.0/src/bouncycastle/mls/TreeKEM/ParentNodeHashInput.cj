// ParentNodeHashInput.cj — 自动翻译
// 源: org.bouncycastle.mls.TreeKEM.ParentNodeHashInput
// 模块: bouncycastle::mls::TreeKEM

use bouncycastle::mls::codec::MLSInputStream
use bouncycastle::mls::codec::MLSOutputStream
use std::io

class ParentNodeHashInput {

    public func writeTo(stream: MLSOutputStream) {
    stream.writeOptional(parentNode)
    stream.writeOpaque(leftHash)
    stream.writeOpaque(rightHash)
    }

}