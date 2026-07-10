// NonMemoableDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.NonMemoableDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::ExtendedDigest

class on {

    public func getAlgorithmName(): String {
    return baseDigest.getAlgorithmName()
    }

    public func getDigestSize(): Int64 {
    return baseDigest.getDigestSize()
    }

    public func update(in: Int8) {
    baseDigest.update(in)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    return baseDigest.doFinal(out, outOff)
    }

    public func reset() {
    baseDigest.reset()
    }

    public func getByteLength(): Int64 {
    return baseDigest.getByteLength()
    }

}