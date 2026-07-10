// Capabilities.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.Capabilities
// 模块: bouncycastle::mls::codec

use bouncycastle::mls::crypto::MlsCipherSuite
use std::collection
use std::io

class Capabilities {

    public func getExtensions(): Int16 {
    return extensions
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.writeList(versions)
    stream.writeList(cipherSuites)
    stream.writeList(extensions)
    stream.writeList(proposals)
    stream.writeList(credentials)
    }

}