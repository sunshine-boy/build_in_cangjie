// SM2KeyExchangePrivateParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.SM2KeyExchangePrivateParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters
use bouncycastle::math::ec::ECMultiplier
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::FixedPointCombMultiplier

class SM2KeyExchangePrivateParameters {

    public func isInitiator(): Bool {
    return initiator
    }

    public func getStaticPrivateKey(): ECPrivateKeyParameters {
    return staticPrivateKey
    }

    public func getStaticPublicPoint(): ECPoint {
    return staticPublicPoint
    }

    public func getEphemeralPrivateKey(): ECPrivateKeyParameters {
    return ephemeralPrivateKey
    }

    public func getEphemeralPublicPoint(): ECPoint {
    return ephemeralPublicPoint
    }

}