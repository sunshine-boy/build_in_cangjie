// SnovaPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.snova.SnovaPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::snova

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::util::Arrays

class SnovaPrivateKeyParameters {

    public func getPrivateKey(): Array<Int8> {
    return Arrays.clone(privateKey)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(privateKey)
    }

    public func getParameters(): SnovaParameters {
    return parameters
    }

}