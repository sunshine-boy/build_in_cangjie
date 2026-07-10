// Longs.cj — 自动翻译
// 源: org.bouncycastle.util.Longs
// 模块: bouncycastle::util

use bouncycastle::math::raw::Bits

class Longs {

    static public func bitCount(i: Int64): Int64 {
    return Integers.bitCount((int)i)            +  Integers.bitCount((int)(i >>> 32))
    }

    static public func bitLength(i: Int64): Int64 {
    return SIZE - numberOfLeadingZeros(i)
    }

    static public func compare(x: Int64, y: Int64): Int64 {
    return (if(x < y) { -1 } else { (if(x == y) { 0 } else { 1 }) })
    }

    static public func compareUnsigned(x: Int64, y: Int64): Int64 {
    return compare(x + Long.MIN_VALUE, y + Long.MIN_VALUE)
    }

    static public func highestOneBit(i: Int64): Int64 {
    i |= (i >>  1)
    i |= (i >>  2)
    i |= (i >>  4)
    i |= (i >>  8)
    i |= (i >> 16)
    i |= (i >> 32)
    return i - (i >>> 1)
    }

    static public func lowestOneBit(i: Int64): Int64 {
    return i & -i
    }

    static public func numberOfLeadingZeros(i: Int64): Int64 {
    let x: Int64 = (i >>> 32), n = 0.toInt64()
    if (x == 0)        {
            n = 32;
            x = (int) {
        i
    }
    return n + Integers.numberOfLeadingZeros(x)
    }

    static public func numberOfTrailingZeros(i: Int64): Int64 {
    let n: Int64 = DEBRUIJN_TZ[(int)(((i & -i) * 0x045FBAC7992A70DAL) >>> 58)]
    let m: Int64 = (((i & 0xFFFFFFFFL) | (i >>> 32)) - 1L) >> 63
    return n - (int)m
    }

    static public func reverse(i: Int64): Int64 {
    i = Bits.bitPermuteStepSimple(i, 0x5555555555555555L, 1)
    i = Bits.bitPermuteStepSimple(i, 0x3333333333333333L, 2)
    i = Bits.bitPermuteStepSimple(i, 0x0F0F0F0F0F0F0F0FL, 4)
    return reverseBytes(i)
    }

    static public func reverseBytes(i: Int64): Int64 {
    return rotateLeft(i & 0xFF000000FF000000L,  8) |               rotateLeft(i & 0x00FF000000FF0000L, 24) |               rotateLeft(i & 0x0000FF000000FF00L, 40) |               rotateLeft(i & 0x000000FF000000FFL, 56)
    }

    static public func rotateLeft(i: Int64, distance: Int64): Int64 {
    return (i << distance) | (i >>> -distance)
    }

    static public func rotateRight(i: Int64, distance: Int64): Int64 {
    return (i >>> distance) | (i << -distance)
    }

    static public func valueOf(value: Int64): Int64 {
    return Int64(value)
    }

    static public func xorTo(len: Int64, x: Array<Int64>, xOff: Int64, z: Array<Int64>, zOff: Int64) {
    for (i in 0..len) {
        z[zOff + i] ^= x[xOff + i]
    }
    }

    static public func divideUnsigned(dividend: Int64, divisor: Int64): Int64 {
    if (divisor < 0L)        {
            // divisor > Long.MAX_VALUE (unsigned): quotient is 0 or 1.
            return compareUnsigned(dividend, divisor) {
        (if(< 0) { 0L } else { 1L })
    }
    if (dividend >= 0L) {
        return dividend / divisor
    }
    // Approximate, then correct (Hacker's Delight 9-3 / Guava UnsignedLongs).
    (if(dLongs).        long quotient = ((dividend >>> 1) / divisor) << 1;        long rem = dividend - quotient * divisor;        return quotient + (compareUnsigned(rem, divisor) >= 0) { 1L } else { 0L) })
    }

    static public func parseUnsignedLong(s: String): Int64 {
    return new java.math.BigInteger(s).longValue()
    }

}