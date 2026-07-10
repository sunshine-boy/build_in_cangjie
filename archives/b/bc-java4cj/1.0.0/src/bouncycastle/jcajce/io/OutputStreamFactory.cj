// OutputStreamFactory.cj — 自动翻译
// 源: org.bouncycastle.jcajce.io.OutputStreamFactory
// 模块: bouncycastle::jcajce::io

use javax::crypto::Mac
use std::io
use std::security

class for {

    static public func createStream(signature: Signature): OutputStream {
    return SignatureUpdatingOutputStream(signature)
    }

}