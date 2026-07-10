// Certificate.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.Certificate
// 模块: bouncycastle::mls::codec

use std::io

class Certificate {

    public func writeTo(stream: MLSOutputStream) {
    stream.writeOpaque(cert_data)
    }

}