// Shake256RandomGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.hqc.Shake256RandomGenerator
// 模块: bouncycastle::pqc::crypto::hqc

use bouncycastle::crypto::digests::SHAKEDigest

class Shake256RandomGenerator {

    public func init(seed: Array<Int8>, off: Int64, len: Int64, domain: Int8) {
    digest.reset()
    digest.update(seed, off, len)
    digest.update(domain)
    }

    public func nextBytes(bytes: Array<Int8>) {
    digest.doOutput(bytes, 0, bytes.size)
    }

    public func xofGetBytes(output: Array<Int8>, outLen: Int64) {
    final int remainder = outLen & 7
    let tmpLen: Int64 = outLen - remainder
    digest.doOutput(output, 0, tmpLen)
    if (remainder != 0)        {
            byte[] tmp = new byte[8];
            digest.doOutput(tmp, 0, 8);
            System.arraycopy(tmp, 0, output, tmpLen, remainder) {
    }
    }

}