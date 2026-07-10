// DSAParameterGenerationParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.DSAParameterGenerationParameters
// 模块: bouncycastle::crypto::params

use std::security

class DSAParameterGenerationParameters {

    public func getL(): Int64 {
    return l
    }

    public func getN(): Int64 {
    return n
    }

    public func getCertainty(): Int64 {
    return certainty
    }

    public func getRandom(): SecureRandom {
    return random
    }

    public func getUsageIndex(): Int64 {
    return usageIndex
    }

}