// HAETAEPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.haetae.HAETAEPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::haetae

use bouncycastle::util::Arrays

class HAETAEPrivateKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(seed_sk)
    }

    public func getSeedSk(): Array<Int8> {
    return Arrays.clone(seed_sk)
    }

}