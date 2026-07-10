// ECDHUPublicParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.ECDHUPublicParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters

class ECDHUPublicParameters {

    public func getStaticPublicKey(): ECPublicKeyParameters {
    return staticPublicKey
    }

    public func getEphemeralPublicKey(): ECPublicKeyParameters {
    return ephemeralPublicKey
    }

}