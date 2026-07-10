// HawkPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.hawk.HawkPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::hawk

use bouncycastle::util::Arrays

class HawkPrivateKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(priv)
    }

}