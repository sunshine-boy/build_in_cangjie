// HawkPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.hawk.HawkPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::hawk

use bouncycastle::util::Arrays

class HawkPublicKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(pub)
    }

}