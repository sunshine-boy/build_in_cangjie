// ShortenedDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.ShortenedDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::ExtendedDigest

class that {

    public func getAlgorithmName(): String {
    return baseDigest.getAlgorithmName() + "(" + length * 8 + ")"
    }

    public func getDigestSize(): Int64 {
    return length
    }

    public func update(in: Int8) {
    baseDigest.update(in)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    let tmp: Array<Int8> = Array<Int8>(baseDigest.getDigestSize())
    baseDigest.doFinal(tmp, 0)
    Array::copyOf(tmp,  length)
    return length
    }

    public func reset() {
    baseDigest.reset()
    }

    public func getByteLength(): Int64 {
    return baseDigest.getByteLength()
    }

}