// CredentialType.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.CredentialType
// 模块: bouncycastle::mls::codec

use std::io

class CredentialType {

    public func writeTo(stream: MLSOutputStream) {
    stream.write(value)
    }

}