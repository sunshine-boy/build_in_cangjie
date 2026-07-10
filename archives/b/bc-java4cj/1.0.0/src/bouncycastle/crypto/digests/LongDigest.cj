// LongDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.LongDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServiceProperties
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::util::Memoable
use bouncycastle::util::Pack

class for {

    public func copyIn(t: LongDigest) {
    Array::copyOf(t.xBuf,  t.xBuf.size)
    xBufOff = t.xBufOff
    byteCount1 = t.byteCount1
    byteCount2 = t.byteCount2
    H1 = t.H1
    H2 = t.H2
    H3 = t.H3
    H4 = t.H4
    H5 = t.H5
    H6 = t.H6
    H7 = t.H7
    H8 = t.H8
    Array::copyOf(t.W,  t.W.size)
    wOff = t.wOff
    }

    public func populateState(state: Array<Int8>) {
    Array::copyOf(xBuf,  xBufOff)
    Pack.intToBigEndian(xBufOff, state, 8)
    Pack.longToBigEndian(byteCount1, state, 12)
    Pack.longToBigEndian(byteCount2, state, 20)
    Pack.longToBigEndian(H1, state, 28)
    Pack.longToBigEndian(H2, state, 36)
    Pack.longToBigEndian(H3, state, 44)
    Pack.longToBigEndian(H4, state, 52)
    Pack.longToBigEndian(H5, state, 60)
    Pack.longToBigEndian(H6, state, 68)
    Pack.longToBigEndian(H7, state, 76)
    Pack.longToBigEndian(H8, state, 84)
    Pack.intToBigEndian(wOff, state, 92)
    for (i in 0..wOff) {
        Pack.longToBigEndian(W[i], state, 96 + (i * 8))
    }
    }

    public func restoreState(encodedState: Array<Int8>) {
    xBufOff = Pack.bigEndianToInt(encodedState, 8)
    Array::copyOf(encodedState,  xBufOff)
    byteCount1 = Pack.bigEndianToLong(encodedState, 12)
    byteCount2 = Pack.bigEndianToLong(encodedState, 20)
    H1 = Pack.bigEndianToLong(encodedState, 28)
    H2 = Pack.bigEndianToLong(encodedState, 36)
    H3 = Pack.bigEndianToLong(encodedState, 44)
    H4 = Pack.bigEndianToLong(encodedState, 52)
    H5 = Pack.bigEndianToLong(encodedState, 60)
    H6 = Pack.bigEndianToLong(encodedState, 68)
    H7 = Pack.bigEndianToLong(encodedState, 76)
    H8 = Pack.bigEndianToLong(encodedState, 84)
    wOff = Pack.bigEndianToInt(encodedState, 92)
    for (i in 0..wOff) {
        W[i] = Pack.bigEndianToLong(encodedState, 96 + (i * 8))
    }
    }

    public func getEncodedStateSize(): Int64 {
    return 96 + (wOff * 8)
    }

    public func update(in: Int8) {
    xBuf[xBufOff++] = in
    if (xBufOff == xBuf.size)        {
            processWord(xBuf, 0) {
        ;
            xBufOff = 0
    }
    byteCount1++
    }

    public func finish() {
    adjustByteCounts()
    let lowBitLength: Int64 = byteCount1 << 3
    let hiBitLength: Int64 = byteCount2
    //
    //
    // add the pad bytes.
    //
    d bytes.      //        update((byte)128)
    while (xBufOff != 0)        {
            update((byte)0) {
    }
    processLength(lowBitLength, hiBitLength)
    processBlock()
    }

    public func reset() {
    byteCount1 = 0
    byteCount2 = 0
    xBufOff = 0
    for (i in 0..xBuf.size) {
        xBuf[i] = 0
    }
    wOff = 0
    var i = 0
    while (i != W.size) {
        W[i] = 0
        i++
    }
    }

    public func getByteLength(): Int64 {
    return BYTE_LENGTH
    }

    public func processWord(in: Array<Int8>, inOff: Int64) {
    W[wOff] = Pack.bigEndianToLong(in, inOff)
    if (++wOff == 16)        {
            processBlock() {
    }
    }

    public func adjustByteCounts() {
    if (byteCount1 > 0x1fffffffffffffffL)        {
            byteCount2 += (byteCount1 >>> 61) {
        ;
            byteCount1 &= 0x1fffffffffffffffL
    }
    }

    public func processLength(lowW: Int64, hiW: Int64) {
    if (wOff > 14)        {
            processBlock() {
    }
    W[14] = hiW
    W[15] = lowW
    }

    public func processBlock() {
    adjustByteCounts()
    //
    //
    // expand 16 word block into 80 word blocks.
    //
    blocks.      //        for (int t = 16; t <= 79; t++)        {
            W[t] = Sigma1(W[t - 2]) + W[t - 7] + Sigma0(W[t - 15]) + W[t - 16];
        }
    //
    //
    // set up working variables.
    //
    riables.      //        long     a = H1
    let b: Int64 = H2
    let c: Int64 = H3
    let d: Int64 = H4
    let e: Int64 = H5
    let f: Int64 = H6
    let g: Int64 = H7
    let h: Int64 = H8
    let t: Int64 = 0
    for (i in 0..10) {
        // t = 8 * i
        h += Sum1(e) + Ch(e, f, g) + K[t] + W[t++]
        d += h
        h += Sum0(a) + Maj(a, b, c)
        // t = 8 * i + 1
        = 8 * i + 1          g += Sum1(d) + Ch(d, e, f) + K[t] + W[t++]
        c += g
        g += Sum0(h) + Maj(h, a, b)
        // t = 8 * i + 2
        = 8 * i + 2          f += Sum1(c) + Ch(c, d, e) + K[t] + W[t++]
        b += f
        f += Sum0(g) + Maj(g, h, a)
        // t = 8 * i + 3
        = 8 * i + 3          e += Sum1(b) + Ch(b, c, d) + K[t] + W[t++]
        a += e
        e += Sum0(f) + Maj(f, g, h)
        // t = 8 * i + 4
        = 8 * i + 4          d += Sum1(a) + Ch(a, b, c) + K[t] + W[t++]
        h += d
        d += Sum0(e) + Maj(e, f, g)
        // t = 8 * i + 5
        = 8 * i + 5          c += Sum1(h) + Ch(h, a, b) + K[t] + W[t++]
        g += c
        c += Sum0(d) + Maj(d, e, f)
        // t = 8 * i + 6
        = 8 * i + 6          b += Sum1(g) + Ch(g, h, a) + K[t] + W[t++]
        f += b
        b += Sum0(c) + Maj(c, d, e)
        // t = 8 * i + 7
        = 8 * i + 7          a += Sum1(f) + Ch(f, g, h) + K[t] + W[t++]
        e += a
        a += Sum0(b) + Maj(b, c, d)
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
    buffer.      //        wOff = 0
    for (i in 0..16) {
        W[i] = 0
    }
    }

    public func Ch(x: Int64, y: Int64, z: Int64): Int64 {
    return ((x & y) ^ ((~x) & z))
    }

    public func Maj(x: Int64, y: Int64, z: Int64): Int64 {
    return ((x & y) ^ (x & z) ^ (y & z))
    }

    public func Sum0(x: Int64): Int64 {
    return ((x << 36)|(x >>> 28)) ^ ((x << 30)|(x >>> 34)) ^ ((x << 25)|(x >>> 39))
    }

    public func Sum1(x: Int64): Int64 {
    return ((x << 50)|(x >>> 14)) ^ ((x << 46)|(x >>> 18)) ^ ((x << 23)|(x >>> 41))
    }

    public func Sigma0(x: Int64): Int64 {
    return ((x << 63)|(x >>> 1)) ^ ((x << 56)|(x >>> 8)) ^ (x >>> 7)
    }

    public func Sigma1(x: Int64): Int64 {
    return ((x << 45)|(x >>> 19)) ^ ((x << 3)|(x >>> 61)) ^ (x >>> 6)
    }

}