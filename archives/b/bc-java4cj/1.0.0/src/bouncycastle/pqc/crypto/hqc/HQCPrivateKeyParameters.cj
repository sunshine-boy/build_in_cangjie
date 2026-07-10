// HQCPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.hqc.HQCPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::hqc

use bouncycastle::util::Arrays

class HQCPrivateKeyParameters {

    public func getPrivateKey(): Array<Int8> {
    return Arrays.clone(this.sk)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(this.sk)
    }

}