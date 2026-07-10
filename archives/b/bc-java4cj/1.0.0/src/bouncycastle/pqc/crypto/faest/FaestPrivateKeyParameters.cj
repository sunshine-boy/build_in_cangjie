// FaestPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.faest.FaestPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::faest

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::util::Arrays

class FaestPrivateKeyParameters {

    public func getPrivateKey(): Array<Int8> {
    return Arrays.clone(privateKey)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(privateKey)
    }

    public func getParameters(): FaestParameters {
    return parameters
    }

}