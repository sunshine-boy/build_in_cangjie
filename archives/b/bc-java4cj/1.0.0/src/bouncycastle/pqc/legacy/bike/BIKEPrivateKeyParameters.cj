// BIKEPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.bike.BIKEPrivateKeyParameters
// 模块: bouncycastle::pqc::legacy::bike

use bouncycastle::util::Arrays

class BIKEPrivateKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.concatenate(h0, h1, sigma)
    }

}