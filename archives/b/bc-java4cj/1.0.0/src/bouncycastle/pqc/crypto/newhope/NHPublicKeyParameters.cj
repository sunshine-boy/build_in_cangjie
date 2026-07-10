// NHPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.newhope.NHPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::newhope

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::util::Arrays

class NHPublicKeyParameters {

    public func getPubData(): Array<Int8> {
    return Arrays.clone(pubData)
    }

}