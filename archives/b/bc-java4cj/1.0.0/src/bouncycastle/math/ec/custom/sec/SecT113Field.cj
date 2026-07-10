// SecT113Field.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecT113Field
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::raw::Interleave
use bouncycastle::math::raw::Nat
use bouncycastle::math::raw::Nat128
use std::math

class SecT113Field {

    static public func add(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    z[0] = x[0] ^ y[0]
    z[1] = x[1] ^ y[1]
    }

    static public func addExt(xx: Array<Int64>, yy: Array<Int64>, zz: Array<Int64>) {
    zz[0] = xx[0] ^ yy[0]
    zz[1] = xx[1] ^ yy[1]
    zz[2] = xx[2] ^ yy[2]
    zz[3] = xx[3] ^ yy[3]
    }

    static public func addOne(x: Array<Int64>, z: Array<Int64>) {
    z[0] = x[0] ^ 1L
    z[1] = x[1]
    }

    static public func addTo(x: Array<Int64>, z: Array<Int64>) {
    z[0] ^= x[0]
    z[1] ^= x[1]
    }

    static public func fromBigInteger(x: BigInt): Array<Int64> {
    return Nat.fromBigInteger64(113, x)
    }

    static public func halfTrace(x: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat128.createExt64()
    Nat128.copy64(x, z)
    for (i in 0..113) {
        implSquare(z, tt)
        reduce(tt, z)
        implSquare(z, tt)
        reduce(tt, z)
        addTo(x, z)
    }
    }

    static public func invert(x: Array<Int64>, z: Array<Int64>) {
    if (Nat128.isZero64(x))        {
            throw new IllegalStateException() {
    }
    // Itoh-Tsujii inversion
    inversion        long[] t0 = Nat128.create64()
    let t1: Array<Int64> = Nat128.create64()
    square(x, t0)
    multiply(t0, x, t0)
    square(t0, t0)
    multiply(t0, x, t0)
    squareN(t0, 3, t1)
    multiply(t1, t0, t1)
    square(t1, t1)
    multiply(t1, x, t1)
    squareN(t1, 7, t0)
    multiply(t0, t1, t0)
    squareN(t0, 14, t1)
    multiply(t1, t0, t1)
    squareN(t1, 28, t0)
    multiply(t0, t1, t0)
    squareN(t0, 56, t1)
    multiply(t1, t0, t1)
    square(t1, z)
    }

    static public func multiply(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Array<Int64>(8)
    implMultiply(x, y, tt)
    reduce(tt, z)
    }

    static public func multiplyAddToExt(x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>) {
    let tt: Array<Int64> = Array<Int64>(8)
    implMultiply(x, y, tt)
    addExt(zz, tt, zz)
    }

    static public func reduce(xx: Array<Int64>, z: Array<Int64>) {
    let x0: Int64 = xx[0], x1 = xx[1], x2 = xx[2], x3 = xx[3]
    x1 ^= (x3 <<  15) ^ (x3 <<  24)
    x2 ^= (x3 >>> 49) ^ (x3 >>> 40)
    x0 ^= (x2 <<  15) ^ (x2 <<  24)
    x1 ^= (x2 >>> 49) ^ (x2 >>> 40)
    let t: Int64 = x1 >>> 49
    z[0]   = x0 ^ t ^ (t << 9)
    z[1]   = x1 & M49
    }

    static public func reduce15(z: Array<Int64>, zOff: Int64) {
    let z1: Int64 = z[zOff + 1], t = z1 >>> 49
    z[zOff    ] ^= t ^ (t << 9)
    z[zOff + 1]  = z1 & M49
    }

    static public func sqrt(x: Array<Int64>, z: Array<Int64>) {
    let u0: Int64 = Interleave.unshuffle(x[0]), u1 = Interleave.unshuffle(x[1])
    let e0: Int64 = (u0 & 0x00000000FFFFFFFFL) | (u1 << 32)
    let c0: Int64 = (u0 >>> 32) | (u1 & 0xFFFFFFFF00000000L)
    z[0] = e0 ^ (c0 << 57) ^ (c0 << 5)
    z[1] =      (c0 >>> 7) ^ (c0 >>> 59)
    }

    static public func square(x: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat128.createExt64()
    implSquare(x, tt)
    reduce(tt, z)
    }

    static public func squareAddToExt(x: Array<Int64>, zz: Array<Int64>) {
    let tt: Array<Int64> = Nat128.createExt64()
    implSquare(x, tt)
    addExt(zz, tt, zz)
    }

    static public func squareN(x: Array<Int64>, n: Int64, z: Array<Int64>) {
    //        assert n > 0;
    let tt: Array<Int64> = Nat128.createExt64()
    implSquare(x, tt)
    reduce(tt, z)
    while (--n > 0)        {
            implSquare(z, tt);
            reduce(tt, z) {
    }
    }

    static public func trace(x: Array<Int64>): Int64 {
    // Non-zero-trace bits: 0
    bits: 0        return (int)(x[0]) & 1
    }

    static public func implMultiply(x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>) {
    // * "Three-way recursion" as described in "Batch binary Edwards", Daniel J. Bernstein.
    // long f0 = x[0], f1 = x[1];
    f1  = ((f0 >>> 57) ^ (f1 <<  7)) & M57
    f0 &= M57
    let g0: Int64 = y[0], g1 = y[1]
    g1  = ((g0 >>> 57) ^ (g1 <<  7)) & M57
    g0 &= M57
    let u: Array<Int64> = zz
    let H: Array<Int64> = Array<Int64>(6)
    implMulw(u, f0, g0, H, 0)
    // H(0)       57/56 bits
    implMulw(u, f1, g1, H, 2)
    // H(INF)     57/54 bits
    implMulw(u, f0 ^ f1, g0 ^ g1, H, 4)
    // H(1)       57/56 bits
    let r: Int64 = H[1] ^ H[2]
    let z0: Int64 = H[0],             z3 = H[3],             z1 = H[4] ^ z0 ^ r,             z2 = H[5] ^ z3 ^ r
    zz[0] =  z0         ^ (z1 << 57)
    zz[1] = (z1 >>>  7) ^ (z2 << 50)
    zz[2] = (z2 >>> 14) ^ (z3 << 43)
    zz[3] = (z3 >>> 21)
    }

    static public func implMulw(u: Array<Int64>, x: Int64, y: Int64, z: Array<Int64>, zOff: Int64) {
    //        assert x >>> 57 == 0;
    //        assert y >>> 57 == 0;
    //      u[0] = 0;
    u[1] = y
    u[2] = u[1] << 1
    u[3] = u[2] ^ y
    u[4] = u[2] << 1
    u[5] = u[4] ^ y
    u[6] = u[3] << 1
    u[7] = u[6] ^ y
    let j: Int64 = x.toInt64()
    long g, h = 0, l = u[j & 7]
    let k: Int64 = 48
    while (true) {
        j  = (int)(x >>> k)
        g  = u[j & 7]               ^ u[(j >>> 3) & 7] << 3               ^ u[(j >>> 6) & 7] << 6
        l ^= (g << k)
        h ^= (g >>> -k)
        if (!((k -= 9) > 0)) {
            break
        }
    }
    h ^= ((x & 0x0100804020100800L) & ((y << 7) >> 63)) >>> 8
    //        assert h >>> 49 == 0;
    z[zOff    ] = l & M57
    z[zOff + 1] = (l >>> 57) ^ (h << 7)
    }

    static public func implSquare(x: Array<Int64>, zz: Array<Int64>) {
    Interleave.expand64To128(x, 0, 2, zz, 0)
    }

}