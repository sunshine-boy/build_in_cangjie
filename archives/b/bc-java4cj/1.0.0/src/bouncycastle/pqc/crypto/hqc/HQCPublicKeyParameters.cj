// HQCPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.hqc.HQCPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::hqc

use bouncycastle::util::Arrays

class HQCPublicKeyParameters {

    public func getPublicKey(): Array<Int8> {
    return Arrays.clone(pk)
    }

    public func getEncoded(): Array<Int8> {
    return getPublicKey()
    }

}