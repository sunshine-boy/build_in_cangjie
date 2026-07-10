// NTRULPRimePublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntruprime.NTRULPRimePublicKeyParameters
// 模块: bouncycastle::pqc::crypto::ntruprime

use bouncycastle::util::Arrays

class NTRULPRimePublicKeyParameters {

    public func getEncoded(): Array<Int8> {
    let key: Array<Int8> = Array<Int8>(getParameters().getPublicKeyBytes())
    Array::copyOf(seed,  seed.size)
    Array::copyOf(roundEncA,  roundEncA.size)
    return key
    }

}