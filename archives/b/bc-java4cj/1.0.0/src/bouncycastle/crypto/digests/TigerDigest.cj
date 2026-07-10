// TigerDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.TigerDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServiceProperties
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::util::Memoable
use bouncycastle::util::Pack

class TigerDigest {

    public func getAlgorithmName(): String {
    return "Tiger"
    }

    public func getDigestSize(): Int64 {
    return DIGEST_LENGTH
    }

    public func processWord(b: Array<Int8>, off: Int64) {
    x[xOff++] = Pack.littleEndianToLong(b, off)
    if (xOff == x.size)        {
            processBlock() {
    }
    bOff = 0
    }

    public func update(in: Int8) {
    buf[bOff++] = in
    if (bOff == buf.size)        {
            processWord(buf, 0) {
    }
    byteCount++
    }

    public func roundABC(x: Int64, mul: Int64) {
    c ^= x
    a -= t1[(int)c & 0xff] ^ t2[(int)(c >> 16) & 0xff]                ^ t3[(int)(c >> 32) & 0xff] ^ t4[(int)(c >> 48) & 0xff]
    b += t4[(int)(c >> 8) & 0xff] ^ t3[(int)(c >> 24) & 0xff]                ^ t2[(int)(c >> 40) & 0xff] ^ t1[(int)(c >> 56) & 0xff]
    b *= mul
    }

    public func roundBCA(x: Int64, mul: Int64) {
    a ^= x
    b -= t1[(int)a & 0xff] ^ t2[(int)(a >> 16) & 0xff]                ^ t3[(int)(a >> 32) & 0xff] ^ t4[(int)(a >> 48) & 0xff]
    c += t4[(int)(a >> 8) & 0xff] ^ t3[(int)(a >> 24) & 0xff]                ^ t2[(int)(a >> 40) & 0xff] ^ t1[(int)(a >> 56) & 0xff]
    c *= mul
    }

    public func roundCAB(x: Int64, mul: Int64) {
    b ^= x
    c -= t1[(int)b & 0xff] ^ t2[(int)(b >> 16) & 0xff]                ^ t3[(int)(b >> 32) & 0xff] ^ t4[(int)(b >> 48) & 0xff]
    a += t4[(int)(b >> 8) & 0xff] ^ t3[(int)(b >> 24) & 0xff]                ^ t2[(int)(b >> 40) & 0xff] ^ t1[(int)(b >> 56) & 0xff]
    a *= mul
    }

    public func keySchedule() {
    x[0] -= x[7] ^ 0xA5A5A5A5A5A5A5A5L
    x[1] ^= x[0]
    x[2] += x[1]
    x[3] -= x[2] ^ ((~x[1]) << 19)
    x[4] ^= x[3]
    x[5] += x[4]
    x[6] -= x[5] ^ ((~x[4]) >>> 23)
    x[7] ^= x[6]
    x[0] += x[7]
    x[1] -= x[0] ^ ((~x[7]) << 19)
    x[2] ^= x[1]
    x[3] += x[2]
    x[4] -= x[3] ^ ((~x[2]) >>> 23)
    x[5] ^= x[4]
    x[6] += x[5]
    x[7] -= x[6] ^ 0x0123456789ABCDEFL
    }

    public func processBlock() {
    //
    //
    // save abc
    //
    save abc      //        long aa = a
    let bb: Int64 = b
    let cc: Int64 = c
    //
    //
    // rounds and schedule
    //
    schedule      //        roundABC(x[0], 5)
    roundBCA(x[1], 5)
    roundCAB(x[2], 5)
    roundABC(x[3], 5)
    roundBCA(x[4], 5)
    roundCAB(x[5], 5)
    roundABC(x[6], 5)
    roundBCA(x[7], 5)
    keySchedule()
    roundCAB(x[0], 7)
    roundABC(x[1], 7)
    roundBCA(x[2], 7)
    roundCAB(x[3], 7)
    roundABC(x[4], 7)
    roundBCA(x[5], 7)
    roundCAB(x[6], 7)
    roundABC(x[7], 7)
    keySchedule()
    roundBCA(x[0], 9)
    roundCAB(x[1], 9)
    roundABC(x[2], 9)
    roundBCA(x[3], 9)
    roundCAB(x[4], 9)
    roundABC(x[5], 9)
    roundBCA(x[6], 9)
    roundCAB(x[7], 9)
    //
    //
    // feed forward
    //
    forward      //        a ^= aa
    b -= bb
    c += cc
    //
    //
    // clear the x buffer
    //
    x buffer      //        xOff = 0
    var i = 0
    while (i != x.size) {
        x[i] = 0
        i++
    }
    }

    public func processLength(bitLength: Int64) {
    x[7] = bitLength
    }

    public func finish() {
    let bitLength: Int64 = (byteCount << 3)
    update((byte)0x01)
    while (bOff != 0)        {
            update((byte)0) {
    }
    processLength(bitLength)
    processBlock()
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    finish()
    Pack.longToLittleEndian(a, out, outOff)
    Pack.longToLittleEndian(b, out, outOff + 8)
    Pack.longToLittleEndian(c, out, outOff + 16)
    reset()
    return DIGEST_LENGTH
    }

    public func reset() {
    a = 0x0123456789ABCDEFL
    b = 0xFEDCBA9876543210L
    c = 0xF096A5B4C3B2E187L
    xOff = 0
    var i = 0
    while (i != x.size) {
        x[i] = 0
        i++
    }
    bOff = 0
    var i = 0
    while (i != buf.size) {
        buf[i] = 0
        i++
    }
    byteCount = 0
    }

    public func getByteLength(): Int64 {
    return BYTE_LENGTH
    }

    public func copy(): Memoable {
    return TigerDigest(this)
    }

    public func cryptoServiceProperties(): CryptoServiceProperties {
    return Utils.getDefaultProperties(this, 256, purpose)
    }

}