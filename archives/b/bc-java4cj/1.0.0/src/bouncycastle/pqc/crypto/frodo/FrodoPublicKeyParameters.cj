// FrodoPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.frodo.FrodoPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::frodo

use bouncycastle::util::Arrays

class FrodoPublicKeyParameters {

    public func getPublicKey(): Array<Int8> {
    return Arrays.clone(publicKey)
    }

    public func getEncoded(): Array<Int8> {
    return getPublicKey()
    }

}