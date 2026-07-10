// CMCEPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.cmce.CMCEPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::cmce

use bouncycastle::util::Arrays

class CMCEPublicKeyParameters {

    public func getPublicKey(): Array<Int8> {
    return Arrays.clone(publicKey)
    }

    public func getEncoded(): Array<Int8> {
    return getPublicKey()
    }

}