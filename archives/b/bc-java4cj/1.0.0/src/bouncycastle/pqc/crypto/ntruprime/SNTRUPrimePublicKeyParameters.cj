// SNTRUPrimePublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimePublicKeyParameters
// 模块: bouncycastle::pqc::crypto::ntruprime

use bouncycastle::util::Arrays

class SNTRUPrimePublicKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(encH)
    }

}