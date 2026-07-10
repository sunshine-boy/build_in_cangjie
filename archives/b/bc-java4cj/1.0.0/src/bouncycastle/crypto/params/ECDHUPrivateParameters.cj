// ECDHUPrivateParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.ECDHUPrivateParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::FixedPointCombMultiplier

class ECDHUPrivateParameters {

    public func getStaticPrivateKey(): ECPrivateKeyParameters {
    return staticPrivateKey
    }

    public func getEphemeralPrivateKey(): ECPrivateKeyParameters {
    return ephemeralPrivateKey
    }

    public func getEphemeralPublicKey(): ECPublicKeyParameters {
    return ephemeralPublicKey
    }

}