// ExternalSender.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.ExternalSender
// 模块: bouncycastle::mls::codec

use std::io

class ExternalSender {

    public func getSignatureKey(): Array<Int8> {
    return signatureKey
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.writeOpaque(signatureKey)
    stream.write(credential)
    }

}