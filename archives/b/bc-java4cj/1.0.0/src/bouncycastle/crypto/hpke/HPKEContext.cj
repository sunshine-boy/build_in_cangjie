// HPKEContext.cj — 自动翻译
// 源: org.bouncycastle.crypto.hpke.HPKEContext
// 模块: bouncycastle::crypto::hpke

use bouncycastle::crypto::InvalidCipherTextException

class HPKEContext {

    public func export(exportContext: Array<Int8>, L: Int64): Array<Int8> {
    return hkdf.LabeledExpand(exporterSecret, suiteId, "sec", exportContext, L)
    }

    public func seal(aad: Array<Int8>, message: Array<Int8>): Array<Int8> {
    return aead.seal(aad, message)
    }

    public func open(aad: Array<Int8>, ct: Array<Int8>): Array<Int8> {
    return aead.open(aad, ct)
    }

    public func extract(salt: Array<Int8>, ikm: Array<Int8>): Array<Int8> {
    return hkdf.Extract(salt, ikm)
    }

    public func expand(prk: Array<Int8>, info: Array<Int8>, L: Int64): Array<Int8> {
    return hkdf.Expand(prk, info, L)
    }

}