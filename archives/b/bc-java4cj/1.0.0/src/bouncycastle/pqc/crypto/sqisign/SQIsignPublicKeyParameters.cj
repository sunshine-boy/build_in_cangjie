// SQIsignPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.SQIsignPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::sqisign

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::util::Arrays

class SQIsignPublicKeyParameters {

    public func getPublicKey(): Array<Int8> {
    return Arrays.clone(publicKey)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(publicKey)
    }

    public func getParameters(): SQIsignParameters {
    return parameters
    }

}