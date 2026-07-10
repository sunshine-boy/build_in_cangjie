// SLHDSAPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::util::Arrays

class SLHDSAPublicKeyParameters {

    public func getSeed(): Array<Int8> {
    return Arrays.clone(pkSeed)
    }

    public func getRoot(): Array<Int8> {
    return Arrays.clone(pkRoot)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.concatenate(pkSeed, pkRoot)
    }

}