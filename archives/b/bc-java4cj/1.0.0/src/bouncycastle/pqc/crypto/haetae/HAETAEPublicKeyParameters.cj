// HAETAEPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.haetae.HAETAEPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::haetae

use bouncycastle::util::Arrays

class HAETAEPublicKeyParameters {

    public func getP(): Array<Int8> {
    return Arrays.clone(p)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(p)
    }

}