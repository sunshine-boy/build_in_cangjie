// NTRUKeyGenerationParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntru.NTRUKeyGenerationParameters
// 模块: bouncycastle::pqc::crypto::ntru

use bouncycastle::crypto::KeyGenerationParameters
use std::security

class NTRUKeyGenerationParameters {

    public func super(): key {
    return ntruParameters
    }

    public func getParameters(): NTRUParameters {
    return ntruParameters
    }

}