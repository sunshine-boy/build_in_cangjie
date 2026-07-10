// RSAKeyGenerationParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.RSAKeyGenerationParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::KeyGenerationParameters
use std::math
use std::security

class RSAKeyGenerationParameters {

    public func getPublicExponent(): BigInt {
    return publicExponent
    }

    public func getCertainty(): Int64 {
    return certainty
    }

}