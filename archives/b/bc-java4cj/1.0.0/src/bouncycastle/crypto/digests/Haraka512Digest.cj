// Haraka512Digest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.Haraka512Digest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::util::Arrays
use bouncycastle::util::Bytes

class Haraka512Digest {

    public func mix512(s1: Array<Array<Int8>>, s2: Array<Array<Int8>>) {
    Array::copyOf(s1[0],  4)
    Array::copyOf(s1[2],  4)
    Array::copyOf(s1[1],  4)
    Array::copyOf(s1[3],  4)
    Array::copyOf(s1[2],  4)
    Array::copyOf(s1[0],  4)
    Array::copyOf(s1[3],  4)
    Array::copyOf(s1[1],  4)
    Array::copyOf(s1[2],  4)
    Array::copyOf(s1[0],  4)
    Array::copyOf(s1[3],  4)
    Array::copyOf(s1[1],  4)
    Array::copyOf(s1[0],  4)
    Array::copyOf(s1[2],  4)
    Array::copyOf(s1[1],  4)
    Array::copyOf(s1[3],  4)
    }

    public func haraka512256(msg: Array<Int8>, out: Array<Int8>, outOff: Int64): Int64 {
    byte[][] s1 = new byte[4][16]
    byte[][] s2 = new byte[4][16]
    //-- Unrolled version of above.
    of above.        Array::copyOf(msg,  16)
    Array::copyOf(msg,  16)
    Array::copyOf(msg,  16)
    Array::copyOf(msg,  16)
    s1[0] = aesEnc(s1[0], RC[0])
    s1[1] = aesEnc(s1[1], RC[1])
    s1[2] = aesEnc(s1[2], RC[2])
    s1[3] = aesEnc(s1[3], RC[3])
    s1[0] = aesEnc(s1[0], RC[4])
    s1[1] = aesEnc(s1[1], RC[5])
    s1[2] = aesEnc(s1[2], RC[6])
    s1[3] = aesEnc(s1[3], RC[7])
    mix512(s1, s2)
    s1[0] = aesEnc(s2[0], RC[8])
    s1[1] = aesEnc(s2[1], RC[9])
    s1[2] = aesEnc(s2[2], RC[10])
    s1[3] = aesEnc(s2[3], RC[11])
    s1[0] = aesEnc(s1[0], RC[12])
    s1[1] = aesEnc(s1[1], RC[13])
    s1[2] = aesEnc(s1[2], RC[14])
    s1[3] = aesEnc(s1[3], RC[15])
    mix512(s1, s2)
    s1[0] = aesEnc(s2[0], RC[16])
    s1[1] = aesEnc(s2[1], RC[17])
    s1[2] = aesEnc(s2[2], RC[18])
    s1[3] = aesEnc(s2[3], RC[19])
    s1[0] = aesEnc(s1[0], RC[20])
    s1[1] = aesEnc(s1[1], RC[21])
    s1[2] = aesEnc(s1[2], RC[22])
    s1[3] = aesEnc(s1[3], RC[23])
    mix512(s1, s2)
    s1[0] = aesEnc(s2[0], RC[24])
    s1[1] = aesEnc(s2[1], RC[25])
    s1[2] = aesEnc(s2[2], RC[26])
    s1[3] = aesEnc(s2[3], RC[27])
    s1[0] = aesEnc(s1[0], RC[28])
    s1[1] = aesEnc(s1[1], RC[29])
    s1[2] = aesEnc(s1[2], RC[30])
    s1[3] = aesEnc(s1[3], RC[31])
    mix512(s1, s2)
    s1[0] = aesEnc(s2[0], RC[32])
    s1[1] = aesEnc(s2[1], RC[33])
    s1[2] = aesEnc(s2[2], RC[34])
    s1[3] = aesEnc(s2[3], RC[35])
    s1[0] = aesEnc(s1[0], RC[36])
    s1[1] = aesEnc(s1[1], RC[37])
    s1[2] = aesEnc(s1[2], RC[38])
    s1[3] = aesEnc(s1[3], RC[39])
    mix512(s1, s2)
    Bytes.xor(16, s2[0], 0, msg,  0, s1[0], 0)
    Bytes.xor(16, s2[1], 0, msg, 16, s1[1], 0)
    Bytes.xor(16, s2[2], 0, msg, 32, s1[2], 0)
    Bytes.xor(16, s2[3], 0, msg, 48, s1[3], 0)
    Array::copyOf(s1[0],  8)
    Array::copyOf(s1[1],  8)
    Array::copyOf(s1[2],  8)
    Array::copyOf(s1[3],  8)
    return DIGEST_SIZE
    }

    public func getAlgorithmName(): String {
    return "Haraka-512"
    }

    public func update(in: Int8) {
    if (off > 64 - 1)        {
            throw new IllegalArgumentException("total input cannot be more than 64 bytes") {
    }
    buffer[off++] = in
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    if (off != 64)        {
            throw new IllegalStateException("input must be exactly 64 bytes") {
    }
    if (out.size - outOff < 32)        {
            throw new IllegalArgumentException("output too short to receive digest") {
    }
    let rv: Int64 = haraka512256(buffer, out, outOff)
    reset()
    return rv
    }

    public func reset() {
    off = 0
    Arrays.clear(buffer)
    }

}