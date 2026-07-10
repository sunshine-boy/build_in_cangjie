// SPHINCSPlusPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusPrivateKeyParameters
// 模块: bouncycastle::pqc::legacy::sphincsplus

use bouncycastle::util::Arrays

class SPHINCSPlusPrivateKeyParameters {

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