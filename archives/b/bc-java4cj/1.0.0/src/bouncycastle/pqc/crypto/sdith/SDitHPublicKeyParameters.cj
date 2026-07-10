// SDitHPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sdith.SDitHPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::sdith

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::util::Arrays

class SDitHPublicKeyParameters {

    public func getParameters(): SDitHParameters {
    return parameters
    }

    public func getHASeed(): Array<Int8> {
    return Arrays.clone(hASeed)
    }

    public func getY(): Array<Int8> {
    return Arrays.clone(y)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.concatenate(hASeed, y)
    }

}