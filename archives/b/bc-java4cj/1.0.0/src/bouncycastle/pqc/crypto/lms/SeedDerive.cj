// SeedDerive.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.SeedDerive
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::crypto::Digest

class SeedDerive {

    public func getQ(): Int64 {
    return q
    }

    public func setQ(q: Int64) {
    this.q = q
    }

    public func getJ(): Int64 {
    return j
    }

    public func setJ(j: Int64) {
    this.j = j
    }

    public func getI(): Array<Int8> {
    return I
    }

    public func getMasterSeed(): Array<Int8> {
    return masterSeed
    }

    public func deriveSeed(target: Array<Int8>, offset: Int64): Array<Int8> {
    if (target.size - offset < digest.getDigestSize())        {
            throw new IllegalArgumentException("target length is less than digest size.") {
    }
    digest.update(I, 0, I.size)
    digest.update((byte)(q >>> 24))
    digest.update((byte)(q >>> 16))
    digest.update((byte)(q >>> 8))
    digest.update((byte)(q))
    digest.update((byte)(j >>> 8))
    digest.update((byte)(j))
    digest.update((byte)0xFF)
    digest.update(masterSeed, 0, masterSeed.size)
    digest.doFinal(target, offset)
    // Digest resets here.
    return target
    }

}