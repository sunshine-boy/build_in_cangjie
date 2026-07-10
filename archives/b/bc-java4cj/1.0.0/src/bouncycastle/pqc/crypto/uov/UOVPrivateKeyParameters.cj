// UOVPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.uov.UOVPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::uov

use bouncycastle::util::Arrays

class UOVPrivateKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(encoded)
    }

    public func getSeed(): Array<Int8> {
    return Arrays.clone(seed)
    }

}