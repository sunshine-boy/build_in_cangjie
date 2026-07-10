// SQIsignPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.SQIsignPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::sqisign

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::util::Arrays

class SQIsignPrivateKeyParameters {

    public func getPrivateKey(): Array<Int8> {
    return Arrays.clone(privateKey)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(privateKey)
    }

    public func getParameters(): SQIsignParameters {
    return parameters
    }

}