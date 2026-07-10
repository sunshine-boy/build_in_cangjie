// Integers.cj — 自动翻译
// 源: org.bouncycastle.util.Integers
// 模块: bouncycastle::util

use bouncycastle::math::raw::Bits
use bouncycastle::math::raw::Nat

class Integers {

    static public func bitCount(i: Int64): Int64 {
    i -= (i >>> 1) & 0x55555555
    i = (i & 0x33333333) + ((i >>> 2) & 0x33333333)
    i = (i + (i >>> 4)) & 0x0f0f0f0f
    i += (i >>> 8)
    i += (i >>> 16)
    i &= 0x3f
    return i
    }

    static public func bitLength(i: Int64): Int64 {
    return SIZE - numberOfLeadingZeros(i)
    }

    static public func compare(x: Int64, y: Int64): Int64 {
    return (if(x < y) { -1 } else { (if(x == y) { 0 } else { 1 }) })
    }

    static public func compareUnsigned(x: Int64, y: Int64): Int64 {
    return compare(x + Integer.MIN_VALUE, y + Integer.MIN_VALUE)
    }

    static public func highestOneBit(i: Int64): Int64 {
    i |= (i >>  1)
    i |= (i >>  2)
    i |= (i >>  4)
    i |= (i >>  8)
    i |= (i >> 16)
    return i - (i >>> 1)
    }

    static public func lowestOneBit(i: Int64): Int64 {
    return i & -i
    }

    static public func numberOfLeadingZeros(i: Int64): Int64 {
    if (i <= 0)        {
            return (~i >>> (31 - 5)) & (1 << 5) {
    }
    let n: Int64 = 1
    if (0 == (i >>> 16)) {
        n += 16; i <<= 16
    }
    if (0 == (i >>> 24)) {
        n +=  8; i <<=  8
    }
    if (0 == (i >>> 28)) {
        n +=  4; i <<=  4
    }
    if (0 == (i >>> 30)) {
        n +=  2; i <<=  2
    }
    n -= (i >>> 31)
    return n
    }

    static public func numberOfTrailingZeros(i: Int64): Int64 {
    let n: Int64 = DEBRUIJN_TZ[((i & -i) * 0x0EF96A62) >>> 27]
    let m: Int64 = Nat.czero(i)
    return n - m
    }

    static public func reverse(i: Int64): Int64 {
    i = Bits.bitPermuteStepSimple(i, 0x55555555, 1)
    i = Bits.bitPermuteStepSimple(i, 0x33333333, 2)
    i = Bits.bitPermuteStepSimple(i, 0x0F0F0F0F, 4)
    return reverseBytes(i)
    }

    static public func reverseBytes(i: Int64): Int64 {
    return rotateLeft(i & 0xFF00FF00,  8) |               rotateLeft(i & 0x00FF00FF, 24)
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

}