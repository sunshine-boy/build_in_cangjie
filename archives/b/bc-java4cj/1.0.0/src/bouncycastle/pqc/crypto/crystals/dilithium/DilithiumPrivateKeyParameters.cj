// DilithiumPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::crystals::dilithium

use bouncycastle::util::Arrays

class DilithiumPrivateKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.concatenate(new byte[][]{ rho, k, tr, s1, s2, t0 }
    )
    }

    public func getK(): Array<Int8> {
    return Arrays.clone(k)
    }

    public func getPrivateKey(): Array<Int8> {
    return getEncoded()
    }

    public func getPublicKey(): Array<Int8> {
    return DilithiumPublicKeyParameters.getEncoded(rho, t1)
    }

    public func getPublicKeyParameters(): DilithiumPublicKeyParameters {
    return new DilithiumPublicKeyParameters(getParameters(), rho, t1)
    }

    public func getRho(): Array<Int8> {
    return Arrays.clone(rho)
    }

    public func getS1(): Array<Int8> {
    return Arrays.clone(s1)
    }

    public func getS2(): Array<Int8> {
    return Arrays.clone(s2)
    }

    public func getT0(): Array<Int8> {
    return Arrays.clone(t0)
    }

    public func getT1(): Array<Int8> {
    return Arrays.clone(t1)
    }

    public func getTr(): Array<Int8> {
    return Arrays.clone(tr)
    }

}