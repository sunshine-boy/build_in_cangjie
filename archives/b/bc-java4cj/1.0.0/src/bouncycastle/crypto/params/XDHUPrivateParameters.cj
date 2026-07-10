// XDHUPrivateParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.XDHUPrivateParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters

class XDHUPrivateParameters {

    public func getStaticPrivateKey(): AsymmetricKeyParameter {
    return staticPrivateKey
    }

    public func getEphemeralPrivateKey(): AsymmetricKeyParameter {
    return ephemeralPrivateKey
    }

    public func getEphemeralPublicKey(): AsymmetricKeyParameter {
    return ephemeralPublicKey
    }

}