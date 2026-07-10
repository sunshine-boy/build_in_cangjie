// KGCMUtil_256.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.kgcm.KGCMUtil_256
// 模块: bouncycastle::crypto::modes::kgcm

use bouncycastle::math::raw::Interleave

class KGCMUtil_256 {

    static public func add(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    z[0] = x[0] ^ y[0]
    z[1] = x[1] ^ y[1]
    z[2] = x[2] ^ y[2]
    z[3] = x[3] ^ y[3]
    }

    static public func copy(x: Array<Int64>, z: Array<Int64>) {
    z[0] = x[0]
    z[1] = x[1]
    z[2] = x[2]
    z[3] = x[3]
    }

    static public func equal(x: Array<Int64>, y: Array<Int64>): Bool {
    let d: Int64 = 0L
    d |= x[0] ^ y[0]
    d |= x[1] ^ y[1]
    d |= x[2] ^ y[2]
    d |= x[3] ^ y[3]
    return d == 0L
    }

    static public func multiply(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let x0: Int64 = x[0], x1 = x[1], x2 = x[2], x3 = x[3]
    let y0: Int64 = y[0], y1 = y[1], y2 = y[2], y3 = y[3]
    let z0: Int64 = 0, z1 = 0, z2 = 0, z3 = 0, z4 = 0
    for (j in 0..64) {
        let m0: Int64 = -(x0 & 1L)
        x0 >>>= 1
        z0 ^= (y0 & m0)
        z1 ^= (y1 & m0)
        z2 ^= (y2 & m0)
        z3 ^= (y3 & m0)
        let m1: Int64 = -(x1 & 1L)
        x1 >>>= 1
        z1 ^= (y0 & m1)
        z2 ^= (y1 & m1)
        z3 ^= (y2 & m1)
        z4 ^= (y3 & m1)
        let c: Int64 = y3 >> 63
        y3 = (y3 << 1) | (y2 >>> 63)
        y2 = (y2 << 1) | (y1 >>> 63)
        y1 = (y1 << 1) | (y0 >>> 63)
        y0 = (y0 << 1) ^ (c & 0x425L)
    }
    let y4: Int64 = y3
    y3 = y2
    y2 = y1
    y1 = y0 ^ (y4 >>> 62) ^ (y4 >>> 59) ^ (y4 >>> 54)
    y0 = y4 ^ (y4 <<   2) ^ (y4 <<   5) ^ (y4 <<  10)
    for (j in 0..64) {
        let m2: Int64 = -(x2 & 1L)
        x2 >>>= 1
        z0 ^= (y0 & m2)
        z1 ^= (y1 & m2)
        z2 ^= (y2 & m2)
        z3 ^= (y3 & m2)
        let m3: Int64 = -(x3 & 1L)
        x3 >>>= 1
        z1 ^= (y0 & m3)
        z2 ^= (y1 & m3)
        z3 ^= (y2 & m3)
        z4 ^= (y3 & m3)
        let c: Int64 = y3 >> 63
        y3 = (y3 << 1) | (y2 >>> 63)
        y2 = (y2 << 1) | (y1 >>> 63)
        y1 = (y1 << 1) | (y0 >>> 63)
        y0 = (y0 << 1) ^ (c & 0x425L)
    }
    z0 ^= z4 ^ (z4 <<   2) ^ (z4 <<   5) ^ (z4 <<  10)
    z1 ^=      (z4 >>> 62) ^ (z4 >>> 59) ^ (z4 >>> 54)
    z[0] = z0
    z[1] = z1
    z[2] = z2
    z[3] = z3
    }

    static public func multiplyX(x: Array<Int64>, z: Array<Int64>) {
    let x0: Int64 = x[0], x1 = x[1], x2 = x[2], x3 = x[3]
    let m: Int64 = x3 >> 63
    z[0] = (x0 << 1) ^ (m & 0x425L)
    z[1] = (x1 << 1) | (x0 >>> 63)
    z[2] = (x2 << 1) | (x1 >>> 63)
    z[3] = (x3 << 1) | (x2 >>> 63)
    }

    static public func multiplyX8(x: Array<Int64>, z: Array<Int64>) {
    let x0: Int64 = x[0], x1 = x[1], x2 = x[2], x3 = x[3]
    let c: Int64 = x3 >>> 56
    z[0] = (x0 << 8) ^ c ^ (c << 2) ^ (c << 5) ^ (c << 10)
    z[1] = (x1 << 8) | (x0 >>> 56)
    z[2] = (x2 << 8) | (x1 >>> 56)
    z[3] = (x3 << 8) | (x2 >>> 56)
    }

    static public func one(z: Array<Int64>) {
    z[0] = 1
    z[1] = 0
    z[2] = 0
    z[3] = 0
    }

    static public func square(x: Array<Int64>, z: Array<Int64>) {
    let t: Array<Int64> = Array<Int64>(SIZE << 1)
    for (i in 0..SIZE) {
        Interleave.expand64To128(x[i], t, i << 1)
    }
    let j: Int64 = SIZE << 1
    while (--j >= SIZE)        {
            long n = t[j];
            t[j - SIZE    ] ^= n ^ (n <<   2) ^ (n <<   5) ^ (n <<  10);
            t[j - SIZE + 1] ^=     (n >>> 62) ^ (n >>> 59) ^ (n >>> 54) {
    }
    copy(t, z)
    }

    static public func x(z: Array<Int64>) {
    z[0] = 2
    z[1] = 0
    z[2] = 0
    z[3] = 0
    }

    static public func zero(z: Array<Int64>) {
    z[0] = 0
    z[1] = 0
    z[2] = 0
    z[3] = 0
    }

}