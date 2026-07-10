// SABERPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.saber.SABERPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::saber

use bouncycastle::util::Arrays

class SABERPublicKeyParameters {

    public func getPublicKey(): Array<Int8> {
    return Arrays.clone(publicKey)
    }

    public func getEncoded(): Array<Int8> {
    return getPublicKey()
    }

}