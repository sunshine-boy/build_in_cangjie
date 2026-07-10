// BIKEPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.bike.BIKEPublicKeyParameters
// 模块: bouncycastle::pqc::legacy::bike

use bouncycastle::util::Arrays

class BIKEPublicKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(publicKey)
    }

}