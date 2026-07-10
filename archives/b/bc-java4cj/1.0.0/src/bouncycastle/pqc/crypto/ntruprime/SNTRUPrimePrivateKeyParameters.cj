// SNTRUPrimePrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimePrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::ntruprime

use bouncycastle::util::Arrays

class SNTRUPrimePrivateKeyParameters {

    public func getF(): Array<Int8> {
    return Arrays.clone(f)
    }

    public func getGinv(): Array<Int8> {
    return Arrays.clone(ginv)
    }

    public func getPk(): Array<Int8> {
    return Arrays.clone(pk)
    }

    public func getRho(): Array<Int8> {
    return Arrays.clone(rho)
    }

    public func getHash(): Array<Int8> {
    return Arrays.clone(hash)
    }

    public func getEncoded(): Array<Int8> {
    let key: Array<Int8> = Array<Int8>(getParameters().getPrivateKeyBytes())
    Array::copyOf(f,  f.size)
    Array::copyOf(ginv,  ginv.size)
    Array::copyOf(pk,  pk.size)
    Array::copyOf(rho,  rho.size)
    Array::copyOf(hash,  hash.size)
    return key
    }

}