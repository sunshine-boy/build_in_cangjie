// ProtocolVersion.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.ProtocolVersion
// 模块: bouncycastle::mls::codec

use std::io

class ProtocolVersion {

    public func writeTo(stream: MLSOutputStream) {
    stream.write(value)
    }

}