// NTRUPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntru.NTRUPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::ntru

use bouncycastle::util::Arrays

class NTRUPublicKeyParameters {

    public func getPublicKey(): Array<Int8> {
    return Arrays.clone(this.publicKey)
    }

    public func getEncoded(): Array<Int8> {
    return getPublicKey()
    }

}