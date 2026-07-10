// FrodoPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.frodo.FrodoPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::frodo

use bouncycastle::util::Arrays

class FrodoPrivateKeyParameters {

    public func getPrivateKey(): Array<Int8> {
    return Arrays.clone(privateKey)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(privateKey)
    }

}