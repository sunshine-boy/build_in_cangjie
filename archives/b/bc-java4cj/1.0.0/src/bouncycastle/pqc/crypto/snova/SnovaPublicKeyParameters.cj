// SnovaPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.snova.SnovaPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::snova

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::util::Arrays

class SnovaPublicKeyParameters {

    public func getPublicKey(): Array<Int8> {
    return Arrays.clone(publicKey)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(publicKey)
    }

    public func getParameters(): SnovaParameters {
    return parameters
    }

}