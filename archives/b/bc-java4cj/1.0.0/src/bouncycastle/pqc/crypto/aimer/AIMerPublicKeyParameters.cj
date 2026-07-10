// AIMerPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.aimer.AIMerPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::aimer

use bouncycastle::util::Arrays

class AIMerPublicKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(keyData)
    }

}