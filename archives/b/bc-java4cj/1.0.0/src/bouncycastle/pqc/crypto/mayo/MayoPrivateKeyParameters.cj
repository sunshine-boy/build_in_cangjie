// MayoPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mayo.MayoPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::mayo

use bouncycastle::util::Arrays

class MayoPrivateKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(seed_sk)
    }

    public func getSeedSk(): Array<Int8> {
    return Arrays.clone(seed_sk)
    }

}