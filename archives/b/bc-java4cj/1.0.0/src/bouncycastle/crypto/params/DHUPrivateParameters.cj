// DHUPrivateParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.DHUPrivateParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters

class DHUPrivateParameters {

    public func getStaticPrivateKey(): DHPrivateKeyParameters {
    return staticPrivateKey
    }

    public func getEphemeralPrivateKey(): DHPrivateKeyParameters {
    return ephemeralPrivateKey
    }

    public func getEphemeralPublicKey(): DHPublicKeyParameters {
    return ephemeralPublicKey
    }

}