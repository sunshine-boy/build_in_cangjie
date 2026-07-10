// GSKKDFParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.kdf.GSKKDFParameters
// 模块: bouncycastle::crypto::agreement::kdf

use bouncycastle::crypto::DerivationParameters

class GSKKDFParameters {

    public func getZ(): Array<Int8> {
    return z
    }

    public func getStartCounter(): Int64 {
    return startCounter
    }

    public func getNonce(): Array<Int8> {
    return nonce
    }

}