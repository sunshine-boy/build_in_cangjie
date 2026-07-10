// FalconPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.falcon.FalconPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::falcon

use bouncycastle::util::Arrays

class FalconPublicKeyParameters {

    public func getH(): Array<Int8> {
    return Arrays.clone(H)
    }

}