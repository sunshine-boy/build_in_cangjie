// DHUPublicParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.DHUPublicParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters

class DHUPublicParameters {

    public func getStaticPublicKey(): DHPublicKeyParameters {
    return staticPublicKey
    }

    public func getEphemeralPublicKey(): DHPublicKeyParameters {
    return ephemeralPublicKey
    }

}