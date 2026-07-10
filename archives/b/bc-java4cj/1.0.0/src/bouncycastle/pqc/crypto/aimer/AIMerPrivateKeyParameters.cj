// AIMerPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.aimer.AIMerPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::aimer

use bouncycastle::util::Arrays

class AIMerPrivateKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(keyData)
    }

}