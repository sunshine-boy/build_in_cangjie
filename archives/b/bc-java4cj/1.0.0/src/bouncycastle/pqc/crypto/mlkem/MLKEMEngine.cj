// MLKEMEngine.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mlkem.MLKEMEngine
// 模块: bouncycastle::pqc::crypto::mlkem

use bouncycastle::crypto::digests::SHA3Digest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::util::Arrays
use std::security

class MLKEMEngine {

    static public func hash_H(inBuf: Array<Int8>, inOff: Int64, inLen: Int64, outBuf: Array<Int8>, outOff: Int64) {
    implDigest(new SHA3Digest(256), inBuf, inOff, inLen, outBuf, outOff)
    }

    static public func implDigest(digest: SHA3Digest, inBuf: Array<Int8>, inOff: Int64, inLen: Int64, outBuf: Array<Int8>, outOff: Int64) {
    digest.update(inBuf, inOff, inLen)
    digest.doFinal(outBuf, outOff)
    }

    public func cmov(r: Array<Int8>, x: Array<Int8>, xlen: Int64, fail: Int64) {
    let mask: Int64 = (0 - fail) >> 24
    var i = 0
    while (i != xlen) {
        r[i] = (byte)((x[i] & mask) | (r[i] & ~mask))
        i++
    }
    }

    public func constantTimeZeroOnEqual(input: Array<Int8>, expected: Array<Int8>): Int64 {
    let result: Int64 = expected.size ^ input.size
    var i = 0
    while (i != expected.size) {
        result |= input[i] ^ expected[i]
        i++
    }
    return result & 0xff
    }

}