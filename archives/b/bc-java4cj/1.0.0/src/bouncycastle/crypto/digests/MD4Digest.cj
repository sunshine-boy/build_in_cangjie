// MD4Digest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.MD4Digest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServiceProperties
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::util::Memoable
use bouncycastle::util::Pack

class MD4Digest {

    public func copyIn(t: MD4Digest) {
    super.copyIn(t)
    H1 = t.H1
    H2 = t.H2
    H3 = t.H3
    H4 = t.H4
    Array::copyOf(t.X,  t.X.size)
    xOff = t.xOff
    }

    public func getAlgorithmName(): String {
    return "MD4"
    }

    public func getDigestSize(): Int64 {
    return DIGEST_LENGTH
    }

    public func processWord(in: Array<Int8>, inOff: Int64) {
    X[xOff++] = Pack.littleEndianToInt(in, inOff)
    if (xOff == 16)        {
            processBlock() {
    }
    }

    public func processLength(bitLength: Int64) {
    if (xOff > 14)        {
            processBlock() {
    }
    X[14] = (int)(bitLength & 0xffffffff)
    X[15] = (int)(bitLength >>> 32)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    finish()
    Pack.intToLittleEndian(H1, out, outOff)
    Pack.intToLittleEndian(H2, out, outOff + 4)
    Pack.intToLittleEndian(H3, out, outOff + 8)
    Pack.intToLittleEndian(H4, out, outOff + 12)
    reset()
    return DIGEST_LENGTH
    }

    public func reset() {
    super.reset()
    H1 = 0x67452301
    H2 = 0xefcdab89
    H3 = 0x98badcfe
    H4 = 0x10325476
    xOff = 0
    var i = 0
    while (i != X.size) {
        X[i] = 0
        i++
    }
    }

    public func rotateLeft(x: Int64, n: Int64): Int64 {
    return (x << n) | (x >>> (32 - n))
    }

    public func F(u: Int64, v: Int64, w: Int64): Int64 {
    return (u & v) | (~u & w)
    }

    public func G(u: Int64, v: Int64, w: Int64): Int64 {
    return (u & v) | (u & w) | (v & w)
    }

    public func H(u: Int64, v: Int64, w: Int64): Int64 {
    return u ^ v ^ w
    }

    public func processBlock() {
    let a: Int64 = H1
    let b: Int64 = H2
    let c: Int64 = H3
    let d: Int64 = H4
    //
    //
    // Round 1 - F cycle, 16 times.
    //
    6 times.      //        a = rotateLeft(a + F(b, c, d) + X[ 0], S11)
    d = rotateLeft(d + F(a, b, c) + X[ 1], S12)
    c = rotateLeft(c + F(d, a, b) + X[ 2], S13)
    b = rotateLeft(b + F(c, d, a) + X[ 3], S14)
    a = rotateLeft(a + F(b, c, d) + X[ 4], S11)
    d = rotateLeft(d + F(a, b, c) + X[ 5], S12)
    c = rotateLeft(c + F(d, a, b) + X[ 6], S13)
    b = rotateLeft(b + F(c, d, a) + X[ 7], S14)
    a = rotateLeft(a + F(b, c, d) + X[ 8], S11)
    d = rotateLeft(d + F(a, b, c) + X[ 9], S12)
    c = rotateLeft(c + F(d, a, b) + X[10], S13)
    b = rotateLeft(b + F(c, d, a) + X[11], S14)
    a = rotateLeft(a + F(b, c, d) + X[12], S11)
    d = rotateLeft(d + F(a, b, c) + X[13], S12)
    c = rotateLeft(c + F(d, a, b) + X[14], S13)
    b = rotateLeft(b + F(c, d, a) + X[15], S14)
    //
    //
    // Round 2 - G cycle, 16 times.
    //
    6 times.      //        a = rotateLeft(a + G(b, c, d) + X[ 0] + 0x5a827999, S21)
    d = rotateLeft(d + G(a, b, c) + X[ 4] + 0x5a827999, S22)
    c = rotateLeft(c + G(d, a, b) + X[ 8] + 0x5a827999, S23)
    b = rotateLeft(b + G(c, d, a) + X[12] + 0x5a827999, S24)
    a = rotateLeft(a + G(b, c, d) + X[ 1] + 0x5a827999, S21)
    d = rotateLeft(d + G(a, b, c) + X[ 5] + 0x5a827999, S22)
    c = rotateLeft(c + G(d, a, b) + X[ 9] + 0x5a827999, S23)
    b = rotateLeft(b + G(c, d, a) + X[13] + 0x5a827999, S24)
    a = rotateLeft(a + G(b, c, d) + X[ 2] + 0x5a827999, S21)
    d = rotateLeft(d + G(a, b, c) + X[ 6] + 0x5a827999, S22)
    c = rotateLeft(c + G(d, a, b) + X[10] + 0x5a827999, S23)
    b = rotateLeft(b + G(c, d, a) + X[14] + 0x5a827999, S24)
    a = rotateLeft(a + G(b, c, d) + X[ 3] + 0x5a827999, S21)
    d = rotateLeft(d + G(a, b, c) + X[ 7] + 0x5a827999, S22)
    c = rotateLeft(c + G(d, a, b) + X[11] + 0x5a827999, S23)
    b = rotateLeft(b + G(c, d, a) + X[15] + 0x5a827999, S24)
    //
    //
    // Round 3 - H cycle, 16 times.
    //
    6 times.      //        a = rotateLeft(a + H(b, c, d) + X[ 0] + 0x6ed9eba1, S31)
    d = rotateLeft(d + H(a, b, c) + X[ 8] + 0x6ed9eba1, S32)
    c = rotateLeft(c + H(d, a, b) + X[ 4] + 0x6ed9eba1, S33)
    b = rotateLeft(b + H(c, d, a) + X[12] + 0x6ed9eba1, S34)
    a = rotateLeft(a + H(b, c, d) + X[ 2] + 0x6ed9eba1, S31)
    d = rotateLeft(d + H(a, b, c) + X[10] + 0x6ed9eba1, S32)
    c = rotateLeft(c + H(d, a, b) + X[ 6] + 0x6ed9eba1, S33)
    b = rotateLeft(b + H(c, d, a) + X[14] + 0x6ed9eba1, S34)
    a = rotateLeft(a + H(b, c, d) + X[ 1] + 0x6ed9eba1, S31)
    d = rotateLeft(d + H(a, b, c) + X[ 9] + 0x6ed9eba1, S32)
    c = rotateLeft(c + H(d, a, b) + X[ 5] + 0x6ed9eba1, S33)
    b = rotateLeft(b + H(c, d, a) + X[13] + 0x6ed9eba1, S34)
    a = rotateLeft(a + H(b, c, d) + X[ 3] + 0x6ed9eba1, S31)
    d = rotateLeft(d + H(a, b, c) + X[11] + 0x6ed9eba1, S32)
    c = rotateLeft(c + H(d, a, b) + X[ 7] + 0x6ed9eba1, S33)
    b = rotateLeft(b + H(c, d, a) + X[15] + 0x6ed9eba1, S34)
    H1 += a
    H2 += b
    H3 += c
    H4 += d
    //
    //
    // reset the offset and clean out the word buffer.
    //
    buffer.      //        xOff = 0
    var i = 0
    while (i != X.size) {
        X[i] = 0
        i++
    }
    }

    public func copy(): Memoable {
    return MD4Digest(this)
    }

    public func cryptoServiceProperties(): CryptoServiceProperties {
    return Utils.getDefaultProperties(this, purpose)
    }

}