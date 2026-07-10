// KeyGenerationParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.KeyGenerationParameters
// 模块: bouncycastle::crypto

use std::security

class for {

    public func getRandom(): SecureRandom {
    return random
    }

    public func getStrength(): Int64 {
    return strength
    }

}