// FaestPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.faest.FaestPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::faest

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::util::Arrays

class FaestPublicKeyParameters {

    public func getPublicKey(): Array<Int8> {
    return Arrays.clone(publicKey)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(publicKey)
    }

    public func getParameters(): FaestParameters {
    return parameters
    }

}