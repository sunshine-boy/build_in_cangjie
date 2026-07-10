// SenderType.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.SenderType
// 模块: bouncycastle::mls::codec

use std::io

class SenderType {

    public func writeTo(stream: MLSOutputStream) {
    stream.write(value)
    }

}