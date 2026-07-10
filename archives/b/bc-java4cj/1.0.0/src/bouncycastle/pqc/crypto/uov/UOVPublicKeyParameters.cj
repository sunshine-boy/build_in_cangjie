// UOVPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.uov.UOVPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::uov

use bouncycastle::util::Arrays

class UOVPublicKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(encoded)
    }

}