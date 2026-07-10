// NHPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.newhope.NHPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::newhope

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::util::Arrays

class NHPrivateKeyParameters {

    public func getSecData(): Array<Int16> {
    return Arrays.clone(secData)
    }

}