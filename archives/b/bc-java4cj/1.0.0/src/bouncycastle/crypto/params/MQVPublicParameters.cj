// MQVPublicParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.MQVPublicParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters

class MQVPublicParameters {

    public func getStaticPublicKey(): ECPublicKeyParameters {
    return staticPublicKey
    }

    public func getEphemeralPublicKey(): ECPublicKeyParameters {
    return ephemeralPublicKey
    }

}