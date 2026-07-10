// SLHDSAPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::slhdsa

use bouncycastle::util::Arrays

class SLHDSAPublicKeyParameters {

    public func getSeed(): Array<Int8> {
    return Arrays.clone(pk.seed)
    }

    public func getRoot(): Array<Int8> {
    return Arrays.clone(pk.root)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.concatenate(pk.seed, pk.root)
    }

}