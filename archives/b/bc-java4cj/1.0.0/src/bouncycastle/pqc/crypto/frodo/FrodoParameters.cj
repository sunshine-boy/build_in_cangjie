// FrodoParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.frodo.FrodoParameters
// 模块: bouncycastle::pqc::crypto::frodo

use bouncycastle::crypto::Xof
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::pqc::crypto::KEMParameters

class FrodoParameters {

    public func getName(): String {
    return name
    }

    public func getSessionKeySize(): Int64 {
    return defaultKeySize
    }

}