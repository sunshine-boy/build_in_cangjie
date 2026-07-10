// ECKeyGenerationParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.ECKeyGenerationParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::KeyGenerationParameters
use std::security

class ECKeyGenerationParameters {

    public func getDomainParameters(): ECDomainParameters {
    return domainParams
    }

}