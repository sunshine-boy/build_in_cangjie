// SLHDSAPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::slhdsa

use bouncycastle::util::Arrays

class SLHDSAPrivateKeyParameters {

    public func getSeed(): Array<Int8> {
    return Arrays.clone(sk.seed)
    }

    public func getPrf(): Array<Int8> {
    return Arrays.clone(sk.prf)
    }

    public func getPublicSeed(): Array<Int8> {
    return Arrays.clone(pk.seed)
    }

    public func getRoot(): Array<Int8> {
    return Arrays.clone(pk.root)
    }

    public func getPublicKey(): Array<Int8> {
    return Arrays.concatenate(pk.seed, pk.root)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.concatenate(new byte[][]{ sk.seed, sk.prf, pk.seed, pk.root }
    )
    }

    public func getEncodedPublicKey(): Array<Int8> {
    return Arrays.concatenate(pk.seed, pk.root)
    }

}