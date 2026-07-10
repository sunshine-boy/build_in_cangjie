// PicnicPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.picnic.PicnicPrivateKeyParameters
// 模块: bouncycastle::pqc::legacy::picnic

use bouncycastle::util::Arrays

class PicnicPrivateKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(privateKey)
    }

}