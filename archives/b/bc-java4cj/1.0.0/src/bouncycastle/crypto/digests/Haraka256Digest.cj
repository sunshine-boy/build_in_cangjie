// Haraka256Digest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.Haraka256Digest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::util::Arrays
use bouncycastle::util::Bytes

class Haraka256Digest {

    public func mix256(s1: Array<Array<Int8>>, s2: Array<Array<Int8>>) {
    Array::copyOf(s1[0],  4)
    Array::copyOf(s1[1],  4)
    Array::copyOf(s1[0],  4)
    Array::copyOf(s1[1],  4)
    Array::copyOf(s1[0],  4)
    Array::copyOf(s1[1],  4)
    Array::copyOf(s1[0],  4)
    Array::copyOf(s1[1],  4)
    }

    public func haraka256256(msg: Array<Int8>, out: Array<Int8>, outOff: Int64): Int64 {
    byte[][] s1 = new byte[2][16]
    byte[][] s2 = new byte[2][16]
    Array::copyOf(msg,  16)
    Array::copyOf(msg,  16)
    s1[0] = aesEnc(s1[0], RC[0])
    s1[1] = aesEnc(s1[1], RC[1])
    s1[0] = aesEnc(s1[0], RC[2])
    s1[1] = aesEnc(s1[1], RC[3])
    mix256(s1, s2)
    s1[0] = aesEnc(s2[0], RC[4])
    s1[1] = aesEnc(s2[1], RC[5])
    s1[0] = aesEnc(s1[0], RC[6])
    s1[1] = aesEnc(s1[1], RC[7])
    mix256(s1, s2)
    s1[0] = aesEnc(s2[0], RC[8])
    s1[1] = aesEnc(s2[1], RC[9])
    s1[0] = aesEnc(s1[0], RC[10])
    s1[1] = aesEnc(s1[1], RC[11])
    mix256(s1, s2)
    s1[0] = aesEnc(s2[0], RC[12])
    s1[1] = aesEnc(s2[1], RC[13])
    s1[0] = aesEnc(s1[0], RC[14])
    s1[1] = aesEnc(s1[1], RC[15])
    mix256(s1, s2)
    s1[0] = aesEnc(s2[0], RC[16])
    s1[1] = aesEnc(s2[1], RC[17])
    s1[0] = aesEnc(s1[0], RC[18])
    s1[1] = aesEnc(s1[1], RC[19])
    mix256(s1, s2)
    Bytes.xor(16, s2[0], 0, msg,  0, out, outOff)
    Bytes.xor(16, s2[1], 0, msg, 16, out, outOff + 16)
    return DIGEST_SIZE
    }

    public func getAlgorithmName(): String {
    return "Haraka-256"
    }

    public func update(in: Int8) {
    if (off > 32 - 1)        {
            throw new IllegalArgumentException("total input cannot be more than 32 bytes") {
    }
    buffer[off++] = in
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    if (off != 32)        {
            throw new IllegalStateException("input must be exactly 32 bytes") {
    }
    if (out.size - outOff < 32)        {
            throw new IllegalArgumentException("output too short to receive digest") {
    }
    let rv: Int64 = haraka256256(buffer, out, outOff)
    reset()
    return rv
    }

    public func reset() {
    off = 0
    Arrays.clear(buffer)
    }

}