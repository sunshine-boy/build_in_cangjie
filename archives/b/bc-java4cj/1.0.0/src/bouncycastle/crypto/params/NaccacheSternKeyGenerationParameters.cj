// NaccacheSternKeyGenerationParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.NaccacheSternKeyGenerationParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::KeyGenerationParameters
use std::security

class NaccacheSternKeyGenerationParameters {

    public func getCertainty(): Int64 {
    return certainty
    }

    public func getCntSmallPrimes(): Int64 {
    return cntSmallPrimes
    }

    public func isDebug(): Bool {
    return debug
    }

}