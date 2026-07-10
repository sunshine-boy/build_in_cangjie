// ParametersWithRandom.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.ParametersWithRandom
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use std::security

class ParametersWithRandom {

    public func getRandom(): SecureRandom {
    return random
    }

    public func getParameters(): CipherParameters {
    return parameters
    }

}