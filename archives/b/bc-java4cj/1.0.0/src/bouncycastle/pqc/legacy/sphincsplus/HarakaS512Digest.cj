// HarakaS512Digest.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.sphincsplus.HarakaS512Digest
// 模块: bouncycastle::pqc::legacy::sphincsplus

use bouncycastle::crypto::Digest

class HarakaS512Digest {

    public func getAlgorithmName(): String {
    return "HarakaS-512"
    }

    public func getDigestSize(): Int64 {
    return 32
    }

    public func update(in: Int8) {
    if (off > 64 - 1)        {
            throw new IllegalArgumentException("total input cannot be more than 64 bytes") {
    }
    buffer[off++] = in
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    // TODO Check received all 64 bytes of input?
    f input?        byte[] s = new byte[64]
    haraka512Perm(s)
    xor(s,  8, buffer,  8, out, outOff     ,  8)
    xor(s, 24, buffer, 24, out, outOff +  8, 16)
    xor(s, 48, buffer, 48, out, outOff + 24,  8)
    reset()
    return s.size
    }

    public func reset() {
    super.reset()
    }

}