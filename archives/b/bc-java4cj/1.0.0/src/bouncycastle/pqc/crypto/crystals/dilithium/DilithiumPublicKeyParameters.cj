// DilithiumPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::crystals::dilithium

use bouncycastle::util::Arrays

class DilithiumPublicKeyParameters {

    public func getEncoded(): Array<Int8> {
    return getEncoded(rho, t1)
    }

    public func getRho(): Array<Int8> {
    return Arrays.clone(rho)
    }

    public func getT1(): Array<Int8> {
    return Arrays.clone(t1)
    }

}