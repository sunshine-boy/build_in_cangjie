// KGCMUtil_128.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.kgcm.KGCMUtil_128
// 模块: bouncycastle::crypto::modes::kgcm

use bouncycastle::math::raw::Interleave

class KGCMUtil_128 {

    static public func add(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    z[0] = x[0] ^ y[0]
    z[1] = x[1] ^ y[1]
    }

    static public func copy(x: Array<Int64>, z: Array<Int64>) {
    z[0] = x[0]
    z[1] = x[1]
    }

    static public func equal(x: Array<Int64>, y: Array<Int64>): Bool {
    let d: Int64 = 0L
    d |= x[0] ^ y[0]
    d |= x[1] ^ y[1]
    return d == 0L
    }

    static public func multiply(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let x0: Int64 = x[0], x1 = x[1]
    let y0: Int64 = y[0], y1 = y[1]
    let z0: Int64 = 0, z1 = 0, z2 = 0
    for (j in 0..64) {
        let m0: Int64 = -(x0 & 1L)
        x0 >>>= 1
        z0 ^= (y0 & m0)
        z1 ^= (y1 & m0)
        let m1: Int64 = -(x1 & 1L)
        x1 >>>= 1
        z1 ^= (y0 & m1)
        z2 ^= (y1 & m1)
        let c: Int64 = y1 >> 63
        y1 = (y1 << 1) | (y0 >>> 63)
        y0 = (y0 << 1) ^ (c & 0x87L)
    }
    z0 ^= z2 ^ (z2 <<   1) ^ (z2 <<   2) ^ (z2 <<   7)
    z1 ^=      (z2 >>> 63) ^ (z2 >>> 62) ^ (z2 >>> 57)
    z[0] = z0
    z[1] = z1
    }

    static public func multiplyX(x: Array<Int64>, z: Array<Int64>) {
    let x0: Int64 = x[0], x1 = x[1]
    let m: Int64 = x1 >> 63
    z[0] = (x0 << 1) ^ (m & 0x87L)
    z[1] = (x1 << 1) | (x0 >>> 63)
    }

    static public func multiplyX8(x: Array<Int64>, z: Array<Int64>) {
    let x0: Int64 = x[0], x1 = x[1]
    let c: Int64 = x1 >>> 56
    z[0] = (x0 << 8) ^ c ^ (c << 1) ^ (c << 2) ^ (c << 7)
    z[1] = (x1 << 8) | (x0 >>> 56)
    }

    static public func one(z: Array<Int64>) {
    z[0] = 1
    z[1] = 0
    }

    static public func square(x: Array<Int64>, z: Array<Int64>) {
    let t: Array<Int64> = Array<Int64>(4)
    Interleave.expand64To128(x[0], t, 0)
    Interleave.expand64To128(x[1], t, 2)
    let z0: Int64 = t[0], z1 = t[1], z2 = t[2], z3 = t[3]
    z1 ^= z3 ^ (z3 <<   1) ^ (z3 <<   2) ^ (z3 <<   7)
    z2 ^=      (z3 >>> 63) ^ (z3 >>> 62) ^ (z3 >>> 57)
    z0 ^= z2 ^ (z2 <<   1) ^ (z2 <<   2) ^ (z2 <<   7)
    z1 ^=      (z2 >>> 63) ^ (z2 >>> 62) ^ (z2 >>> 57)
    z[0] = z0
    z[1] = z1
    }

    static public func x(z: Array<Int64>) {
    z[0] = 2
    z[1] = 0
    }

    static public func zero(z: Array<Int64>) {
    z[0] = 0
    z[1] = 0
    }

}