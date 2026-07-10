// GCMUtil.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.gcm.GCMUtil
// 模块: bouncycastle::crypto::modes::gcm

use bouncycastle::math::raw::Interleave
use bouncycastle::math::raw::Nat
use bouncycastle::util::Longs
use bouncycastle::util::Pack

class GCMUtil {

    static public func oneAsBytes(): Array<Int8> {
    let tmp: Array<Int8> = Array<Int8>(SIZE_BYTES)
    tmp[0] = (byte)0x80
    return tmp
    }

    static public func oneAsInts(): Array<Int64> {
    let tmp: Array<Int64> = Array<Int64>(SIZE_INTS)
    tmp[0] = 1 << 31
    return tmp
    }

    static public func oneAsLongs(): Array<Int64> {
    let tmp: Array<Int64> = Array<Int64>(SIZE_LONGS)
    tmp[0] = 1L << 63
    return tmp
    }

    static public func areEqual(x: Array<Int8>, y: Array<Int8>): Int8 {
    let d: Int64 = 0
    for (i in 0..SIZE_BYTES) {
        d |= x[i] ^ y[i]
    }
    return Nat.czero(d).toInt8()
    }

    static public func asBytes(x: Array<Int64>): Array<Int8> {
    let z: Array<Int8> = Array<Int8>(SIZE_BYTES)
    Pack.intToBigEndian(x, 0, SIZE_INTS, z, 0)
    return z
    }

    static public func asInts(x: Array<Int8>): Array<Int64> {
    let z: Array<Int64> = Array<Int64>(SIZE_INTS)
    Pack.bigEndianToInt(x, 0, z, 0, SIZE_INTS)
    return z
    }

    static public func asLongs(x: Array<Int8>): Array<Int64> {
    let z: Array<Int64> = Array<Int64>(SIZE_LONGS)
    Pack.bigEndianToLong(x, 0, z, 0, SIZE_LONGS)
    return z
    }

    static public func copy(x: Array<Int8>, z: Array<Int8>) {
    for (i in 0..SIZE_BYTES) {
        z[i] = x[i]
    }
    }

    static public func divideP(x: Array<Int64>, z: Array<Int64>) {
    let x0: Int64 = x[0], x1 = x[1]
    let m: Int64 = x0 >> 63
    x0 ^= (m & E1L)
    z[0] = (x0 << 1) | (x1 >>> 63)
    z[1] = (x1 << 1) | -m
    }

    static public func multiply(x: Array<Int8>, y: Array<Int8>) {
    let t1: Array<Int64> = asLongs(x)
    let t2: Array<Int64> = asLongs(y)
    multiply(t1, t2)
    asBytes(t1, x)
    }

    static public func multiplyP(x: Array<Int64>) {
    let x0: Int64 = x[0], x1 = x[1], x2 = x[2], x3 = x[3]
    let m: Int64 = (x3 << 31) >> 31
    x[0] = (x0 >>> 1) ^ (m & E1)
    x[1] = (x1 >>> 1) | (x0 << 31)
    x[2] = (x2 >>> 1) | (x1 << 31)
    x[3] = (x3 >>> 1) | (x2 << 31)
    }

    static public func multiplyP3(x: Array<Int64>, z: Array<Int64>) {
    let x0: Int64 = x[0], x1 = x[1]
    let c: Int64 = x1 << 61
    z[0] = (x0 >>> 3) ^ c ^ (c >>> 1) ^ (c >>> 2) ^ (c >>> 7)
    z[1] = (x1 >>> 3) | (x0 << 61)
    }

    static public func multiplyP4(x: Array<Int64>, z: Array<Int64>) {
    let x0: Int64 = x[0], x1 = x[1]
    let c: Int64 = x1 << 60
    z[0] = (x0 >>> 4) ^ c ^ (c >>> 1) ^ (c >>> 2) ^ (c >>> 7)
    z[1] = (x1 >>> 4) | (x0 << 60)
    }

    static public func multiplyP7(x: Array<Int64>, z: Array<Int64>) {
    let x0: Int64 = x[0], x1 = x[1]
    let c: Int64 = x1 << 57
    z[0] = (x0 >>> 7) ^ c ^ (c >>> 1) ^ (c >>> 2) ^ (c >>> 7)
    z[1] = (x1 >>> 7) | (x0 << 57)
    }

    static public func multiplyP8(x: Array<Int64>) {
    let x0: Int64 = x[0], x1 = x[1], x2 = x[2], x3 = x[3]
    let c: Int64 = x3 << 24
    x[0] = (x0 >>> 8) ^ c ^ (c >>> 1) ^ (c >>> 2) ^ (c >>> 7)
    x[1] = (x1 >>> 8) | (x0 << 24)
    x[2] = (x2 >>> 8) | (x1 << 24)
    x[3] = (x3 >>> 8) | (x2 << 24)
    }

    static public func multiplyP16(x: Array<Int64>) {
    let x0: Int64 = x[0], x1 = x[1]
    let c: Int64 = x1 << 48
    x[0] = (x0 >>> 16) ^ c ^ (c >>> 1) ^ (c >>> 2) ^ (c >>> 7)
    x[1] = (x1 >>> 16) | (x0 << 48)
    }

    static public func pAsLongs(): Array<Int64> {
    let tmp: Array<Int64> = Array<Int64>(SIZE_LONGS)
    tmp[0] = 1L << 62
    return tmp
    }

    static public func square(x: Array<Int64>, z: Array<Int64>) {
    let t: Array<Int64> = Array<Int64>(SIZE_LONGS * 2)
    Interleave.expand64To128Rev(x[0], t, 0)
    Interleave.expand64To128Rev(x[1], t, 2)
    let z0: Int64 = t[0], z1 = t[1], z2 = t[2], z3 = t[3]
    z1 ^= z3 ^ (z3 >>>  1) ^ (z3 >>>  2) ^ (z3 >>>  7)
    z2 ^=      (z3 <<  63) ^ (z3 <<  62) ^ (z3 <<  57)
    z0 ^= z2 ^ (z2 >>>  1) ^ (z2 >>>  2) ^ (z2 >>>  7)
    z1 ^=      (z2 <<  63) ^ (z2 <<  62) ^ (z2 <<  57)
    z[0] = z0
    z[1] = z1
    }

    static public func xor(x: Array<Int8>, y: Array<Int8>) {
    let i: Int64 = 0
    while (true) {
        x[i] ^= y[i]
        ++i
        x[i] ^= y[i]
        ++i
        x[i] ^= y[i]
        ++i
        x[i] ^= y[i]
        ++i
        if (!(i < SIZE_BYTES)) {
            break
        }
    }
    }

    static public func implMul64(x: Int64, y: Int64): Int64 {
    let x0: Int64 = x & 0x1111111111111111L
    let x1: Int64 = x & 0x2222222222222222L
    let x2: Int64 = x & 0x4444444444444444L
    let x3: Int64 = x & 0x8888888888888888L
    let y0: Int64 = y & 0x1111111111111111L
    let y1: Int64 = y & 0x2222222222222222L
    let y2: Int64 = y & 0x4444444444444444L
    let y3: Int64 = y & 0x8888888888888888L
    let z0: Int64 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1)
    let z1: Int64 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2)
    let z2: Int64 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3)
    let z3: Int64 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0)
    z0 &= 0x1111111111111111L
    z1 &= 0x2222222222222222L
    z2 &= 0x4444444444444444L
    z3 &= 0x8888888888888888L
    return z0 | z1 | z2 | z3
    }

}