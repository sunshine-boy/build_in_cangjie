// SABERPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.saber.SABERPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::saber

use bouncycastle::util::Arrays

class SABERPrivateKeyParameters {

    public func getPrivateKey(): Array<Int8> {
    return Arrays.clone(privateKey)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(privateKey)
    }

}