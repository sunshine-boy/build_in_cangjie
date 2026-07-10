// SHA256Digest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.SHA256Digest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServiceProperties
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Digest
use bouncycastle::crypto::SavableDigest
use bouncycastle::util::Memoable
use bouncycastle::util::Pack

class SHA256Digest {

    static public func newInstance(): SavableDigest {
    return SHA256Digest()
    }

    public func copyIn(t: SHA256Digest) {
    super.copyIn(t)
    H1 = t.H1
    H2 = t.H2
    H3 = t.H3
    H4 = t.H4
    H5 = t.H5
    H6 = t.H6
    H7 = t.H7
    H8 = t.H8
    Array::copyOf(t.X,  t.X.size)
    xOff = t.xOff
    }

    public func getAlgorithmName(): String {
    return "SHA-256"
    }

    public func getDigestSize(): Int64 {
    return DIGEST_LENGTH
    }

    public func processWord(in: Array<Int8>, inOff: Int64) {
    X[xOff] = Pack.bigEndianToInt(in, inOff)
    if (++xOff == 16)        {
            processBlock() {
    }
    }

    public func processLength(bitLength: Int64) {
    if (xOff > 14)        {
            processBlock() {
    }
    X[14] = (int)(bitLength >>> 32)
    X[15] = (int)(bitLength & 0xffffffff)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    finish()
    Pack.intToBigEndian(H1, out, outOff)
    Pack.intToBigEndian(H2, out, outOff + 4)
    Pack.intToBigEndian(H3, out, outOff + 8)
    Pack.intToBigEndian(H4, out, outOff + 12)
    Pack.intToBigEndian(H5, out, outOff + 16)
    Pack.intToBigEndian(H6, out, outOff + 20)
    Pack.intToBigEndian(H7, out, outOff + 24)
    Pack.intToBigEndian(H8, out, outOff + 28)
    reset()
    return DIGEST_LENGTH
    }

    public func reset() {
    super.reset()
    // SHA-256 initial hash value
         * The first 32 bits of the fractional parts of the square roots
         * of the first eight prime numbers
    // H1 = 0x6a09e667;
    H2 = 0xbb67ae85
    H3 = 0x3c6ef372
    H4 = 0xa54ff53a
    H5 = 0x510e527f
    H6 = 0x9b05688c
    H7 = 0x1f83d9ab
    H8 = 0x5be0cd19
    xOff = 0
    var i = 0
    while (i != X.size) {
        X[i] = 0
        i++
    }
    }

    public func processBlock() {
    //
    //
    // expand 16 word block into 64 word blocks.
    //
    blocks.      //        for (int t = 16; t <= 63; t++)        {
            X[t] = Theta1(X[t - 2]) + X[t - 7] + Theta0(X[t - 15]) + X[t - 16];
        }
    //
    //
    // set up working variables.
    //
    riables.      //        int     a = H1
    let b: Int64 = H2
    let c: Int64 = H3
    let d: Int64 = H4
    let e: Int64 = H5
    let f: Int64 = H6
    let g: Int64 = H7
    let h: Int64 = H8
    let t: Int64 = 0
    for (i in 0..8) {
        // t = 8 * i
        h += Sum1(e) + Ch(e, f, g) + K[t] + X[t]
        d += h
        h += Sum0(a) + Maj(a, b, c)
        ++t
        // t = 8 * i + 1
        t = 8 * i + 1            g += Sum1(d) + Ch(d, e, f) + K[t] + X[t]
        c += g
        g += Sum0(h) + Maj(h, a, b)
        ++t
        // t = 8 * i + 2
        t = 8 * i + 2            f += Sum1(c) + Ch(c, d, e) + K[t] + X[t]
        b += f
        f += Sum0(g) + Maj(g, h, a)
        ++t
        // t = 8 * i + 3
        t = 8 * i + 3            e += Sum1(b) + Ch(b, c, d) + K[t] + X[t]
        a += e
        e += Sum0(f) + Maj(f, g, h)
        ++t
        // t = 8 * i + 4
        t = 8 * i + 4            d += Sum1(a) + Ch(a, b, c) + K[t] + X[t]
        h += d
        d += Sum0(e) + Maj(e, f, g)
        ++t
        // t = 8 * i + 5
        t = 8 * i + 5            c += Sum1(h) + Ch(h, a, b) + K[t] + X[t]
        g += c
        c += Sum0(d) + Maj(d, e, f)
        ++t
        // t = 8 * i + 6
        t = 8 * i + 6            b += Sum1(g) + Ch(g, h, a) + K[t] + X[t]
        f += b
        b += Sum0(c) + Maj(c, d, e)
        ++t
        // t = 8 * i + 7
        t = 8 * i + 7            a += Sum1(f) + Ch(f, g, h) + K[t] + X[t]
        e += a
        a += Sum0(b) + Maj(b, c, d)
        ++t
    }
    H1 += a
    H2 += b
    H3 += c
    H4 += d
    H5 += e
    H6 += f
    H7 += g
    H8 += h
    //
    //
    // reset the offset and clean out the word buffer.
    //
    buffer.      //        xOff = 0
    for (i in 0..16) {
        X[i] = 0
    }
    }

    static public func Ch(x: Int64, y: Int64, z: Int64): Int64 {
    return (x & y) ^ ((~x) & z)
    //        return z ^ (x & (y ^ z));
    }

    static public func Maj(x: Int64, y: Int64, z: Int64): Int64 {
    //        return (x & y) ^ (x & z) ^ (y & z);
    return (x & y) | (z & (x ^ y))
    }

    static public func Sum0(x: Int64): Int64 {
    return ((x >>> 2) | (x << 30)) ^ ((x >>> 13) | (x << 19)) ^ ((x >>> 22) | (x << 10))
    }

    static public func Sum1(x: Int64): Int64 {
    return ((x >>> 6) | (x << 26)) ^ ((x >>> 11) | (x << 21)) ^ ((x >>> 25) | (x << 7))
    }

    static public func Theta0(x: Int64): Int64 {
    return ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)
    }

    static public func Theta1(x: Int64): Int64 {
    return ((x >>> 17) | (x << 15)) ^ ((x >>> 19) | (x << 13)) ^ (x >>> 10)
    }

    public func copy(): Memoable {
    return SHA256Digest(this)
    }

    public func getEncodedState(): Array<Int8> {
    let state: Array<Int8> = Array<Int8>(52 + xOff * 4 + 1)
    super.populateState(state)
    Pack.intToBigEndian(H1, state, 16)
    Pack.intToBigEndian(H2, state, 20)
    Pack.intToBigEndian(H3, state, 24)
    Pack.intToBigEndian(H4, state, 28)
    Pack.intToBigEndian(H5, state, 32)
    Pack.intToBigEndian(H6, state, 36)
    Pack.intToBigEndian(H7, state, 40)
    Pack.intToBigEndian(H8, state, 44)
    Pack.intToBigEndian(xOff, state, 48)
    var i = 0
    while (i != xOff) {
        Pack.intToBigEndian(X[i], state, 52 + (i * 4))
        i++
    }
    state[state.size - 1] = (byte)purpose.ordinal()
    return state
    }

    public func cryptoServiceProperties(): CryptoServiceProperties {
    return Utils.getDefaultProperties(this, 256, purpose)
    }

}