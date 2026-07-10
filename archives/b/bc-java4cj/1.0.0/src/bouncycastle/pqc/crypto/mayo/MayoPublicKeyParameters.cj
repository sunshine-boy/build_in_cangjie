// MayoPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mayo.MayoPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::mayo

use bouncycastle::util::Arrays

class MayoPublicKeyParameters {

    public func getP(): Array<Int8> {
    return Arrays.clone(p)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(p)
    }

}