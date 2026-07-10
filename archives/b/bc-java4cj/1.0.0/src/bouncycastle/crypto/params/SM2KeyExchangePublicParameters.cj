// SM2KeyExchangePublicParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.SM2KeyExchangePublicParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters

class SM2KeyExchangePublicParameters {

    public func getStaticPublicKey(): ECPublicKeyParameters {
    return staticPublicKey
    }

    public func getEphemeralPublicKey(): ECPublicKeyParameters {
    return ephemeralPublicKey
    }

}