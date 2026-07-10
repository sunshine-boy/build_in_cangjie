// KDFParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.KDFParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::DerivationParameters

class KDFParameters {

    public func getSharedSecret(): Array<Int8> {
    return shared
    }

    public func getIV(): Array<Int8> {
    return iv
    }

}