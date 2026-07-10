// NTRULPRimePrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntruprime.NTRULPRimePrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::ntruprime

use bouncycastle::util::Arrays

class NTRULPRimePrivateKeyParameters {

    public func getEnca(): Array<Int8> {
    return Arrays.clone(enca)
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
    Array::copyOf(enca,  enca.size)
    Array::copyOf(pk,  pk.size)
    Array::copyOf(rho,  rho.size)
    Array::copyOf(hash,  hash.size)
    return key
    }

}