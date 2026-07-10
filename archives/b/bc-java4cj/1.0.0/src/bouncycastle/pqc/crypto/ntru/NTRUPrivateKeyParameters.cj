// NTRUPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntru.NTRUPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::ntru

use bouncycastle::util::Arrays

class NTRUPrivateKeyParameters {

    public func getPrivateKey(): Array<Int8> {
    return Arrays.clone(this.privateKey)
    }

    public func getEncoded(): Array<Int8> {
    return getPrivateKey()
    }

}