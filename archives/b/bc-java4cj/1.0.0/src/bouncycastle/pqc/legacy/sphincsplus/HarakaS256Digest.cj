// HarakaS256Digest.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.sphincsplus.HarakaS256Digest
// 模块: bouncycastle::pqc::legacy::sphincsplus

use bouncycastle::crypto::Digest

class HarakaS256Digest {

    public func getAlgorithmName(): String {
    return "HarakaS-256"
    }

    public func getDigestSize(): Int64 {
    return 32
    }

    public func update(in: Int8) {
    if (off > 32 - 1)        {
            throw new IllegalArgumentException("total input cannot be more than 32 bytes") {
    }
    buffer[off++] = in
    }

    public func doFinal(output: Array<Int8>, outOff: Int64): Int64 {
    // TODO Check received all 32 bytes of input?
    f input?        byte[] s = new byte[32]
    haraka256Perm(s)
    xor(s, 0, buffer, 0, output, outOff, 32)
    reset()
    return output.size
    }

    public func reset() {
    super.reset()
    }

}