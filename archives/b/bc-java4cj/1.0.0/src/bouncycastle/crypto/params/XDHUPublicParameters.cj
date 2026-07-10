// XDHUPublicParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.XDHUPublicParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters

class XDHUPublicParameters {

    public func getStaticPublicKey(): AsymmetricKeyParameter {
    return staticPublicKey
    }

    public func getEphemeralPublicKey(): AsymmetricKeyParameter {
    return ephemeralPublicKey
    }

}