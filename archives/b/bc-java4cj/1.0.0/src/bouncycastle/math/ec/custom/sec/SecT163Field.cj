// SecT163Field.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecT163Field
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::raw::Interleave
use bouncycastle::math::raw::Nat
use bouncycastle::math::raw::Nat192
use std::math

class SecT163Field {

    static public func add(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    z[0] = x[0] ^ y[0]
    z[1] = x[1] ^ y[1]
    z[2] = x[2] ^ y[2]
    }

    static public func addExt(xx: Array<Int64>, yy: Array<Int64>, zz: Array<Int64>) {
    zz[0] = xx[0] ^ yy[0]
    zz[1] = xx[1] ^ yy[1]
    zz[2] = xx[2] ^ yy[2]
    zz[3] = xx[3] ^ yy[3]
    zz[4] = xx[4] ^ yy[4]
    zz[5] = xx[5] ^ yy[5]
    }

    static public func addOne(x: Array<Int64>, z: Array<Int64>) {
    z[0] = x[0] ^ 1L
    z[1] = x[1]
    z[2] = x[2]
    }

    static public func addTo(x: Array<Int64>, z: Array<Int64>) {
    z[0] ^= x[0]
    z[1] ^= x[1]
    z[2] ^= x[2]
    }

    static public func fromBigInteger(x: BigInt): Array<Int64> {
    return Nat.fromBigInteger64(163, x)
    }

    static public func halfTrace(x: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat192.createExt64()
    Nat192.copy64(x, z)
    for (i in 0..163) {
        implSquare(z, tt)
        reduce(tt, z)
        implSquare(z, tt)
        reduce(tt, z)
        addTo(x, z)
    }
    }

    static public func invert(x: Array<Int64>, z: Array<Int64>) {
    if (Nat192.isZero64(x))        {
            throw new IllegalStateException() {
    }
    // Itoh-Tsujii inversion with bases { 2, 3 }
    { 2, 3 }
    let t0: Array<Int64> = Nat192.create64()
    let t1: Array<Int64> = Nat192.create64()
    square(x, t0)
    // 3 | 162
    / 3 | 162        squareN(t0, 1, t1)
    multiply(t0, t1, t0)
    squareN(t1, 1, t1)
    multiply(t0, t1, t0)
    // 3 | 54
    // 3 | 54
    squareN(t0, 3, t1)
    multiply(t0, t1, t0)
    squareN(t1, 3, t1)
    multiply(t0, t1, t0)
    // 3 | 18
    // 3 | 18
    squareN(t0, 9, t1)
    multiply(t0, t1, t0)
    squareN(t1, 9, t1)
    multiply(t0, t1, t0)
    // 3 | 6
    // 3 | 6
    squareN(t0, 27, t1)
    multiply(t0, t1, t0)
    squareN(t1, 27, t1)
    multiply(t0, t1, t0)
    // 2 | 2
    // 2 | 2
    squareN(t0, 81, t1)
    multiply(t0, t1, z)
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
    let x0: Int64 = xx[0], x1 = xx[1], x2 = xx[2], x3 = xx[3], x4 = xx[4], x5 = xx[5]
    x2 ^= (x5 <<  29) ^ (x5 <<  32) ^ (x5 <<  35) ^ (x5 <<  36)
    x3 ^= (x5 >>> 35) ^ (x5 >>> 32) ^ (x5 >>> 29) ^ (x5 >>> 28)
    x1 ^= (x4 <<  29) ^ (x4 <<  32) ^ (x4 <<  35) ^ (x4 <<  36)
    x2 ^= (x4 >>> 35) ^ (x4 >>> 32) ^ (x4 >>> 29) ^ (x4 >>> 28)
    x0 ^= (x3 <<  29) ^ (x3 <<  32) ^ (x3 <<  35) ^ (x3 <<  36)
    x1 ^= (x3 >>> 35) ^ (x3 >>> 32) ^ (x3 >>> 29) ^ (x3 >>> 28)
    let t: Int64 = x2 >>> 35
    z[0]   = x0 ^ t ^ (t << 3) ^ (t << 6) ^ (t << 7)
    z[1]   = x1
    z[2]   = x2 & M35
    }

    static public func reduce29(z: Array<Int64>, zOff: Int64) {
    let z2: Int64 = z[zOff + 2], t = z2 >>> 35
    z[zOff    ] ^= t ^ (t << 3) ^ (t << 6) ^ (t << 7)
    z[zOff + 2]  = z2 & M35
    }

    static public func sqrt(x: Array<Int64>, z: Array<Int64>) {
    let odd: Array<Int64> = Nat192.create64()
    long u0, u1
    u0 = Interleave.unshuffle(x[0])
    u1 = Interleave.unshuffle(x[1])
    let e0: Int64 = (u0 & 0x00000000FFFFFFFFL) | (u1 << 32)
    odd[0]  = (u0 >>> 32) | (u1 & 0xFFFFFFFF00000000L)
    u0 = Interleave.unshuffle(x[2])
    let e1: Int64 = (u0 & 0x00000000FFFFFFFFL)
    odd[1]  = (u0 >>> 32)
    multiply(odd, ROOT_Z, z)
    z[0] ^= e0
    z[1] ^= e1
    }

    static public func square(x: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat192.createExt64()
    implSquare(x, tt)
    reduce(tt, z)
    }

    static public func squareAddToExt(x: Array<Int64>, zz: Array<Int64>) {
    let tt: Array<Int64> = Nat192.createExt64()
    implSquare(x, tt)
    addExt(zz, tt, zz)
    }

    static public func squareN(x: Array<Int64>, n: Int64, z: Array<Int64>) {
    //        assert n > 0;
    let tt: Array<Int64> = Nat192.createExt64()
    implSquare(x, tt)
    reduce(tt, z)
    while (--n > 0)        {
            implSquare(z, tt);
            reduce(tt, z) {
    }
    }

    static public func trace(x: Array<Int64>): Int64 {
    // Non-zero-trace bits: 0, 157
    : 0, 157        return (int)(x[0] ^ (x[2] >>> 29)) & 1
    }

    static public func implCompactExt(zz: Array<Int64>) {
    let z0: Int64 = zz[0], z1 = zz[1], z2 = zz[2], z3 = zz[3], z4 = zz[4], z5 = zz[5]
    zz[0] =  z0         ^ (z1 << 55)
    zz[1] = (z1 >>>  9) ^ (z2 << 46)
    zz[2] = (z2 >>> 18) ^ (z3 << 37)
    zz[3] = (z3 >>> 27) ^ (z4 << 28)
    zz[4] = (z4 >>> 36) ^ (z5 << 19)
    zz[5] = (z5 >>> 45)
    }

    static public func implMultiply(x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>) {
    // * "Five-way recursion" as described in "Batch binary Edwards", Daniel J. Bernstein.
    // long f0 = x[0], f1 = x[1], f2 = x[2];
    f2  = ((f1 >>> 46) ^ (f2 << 18))
    f1  = ((f0 >>> 55) ^ (f1 <<  9)) & M55
    f0 &= M55
    let g0: Int64 = y[0], g1 = y[1], g2 = y[2]
    g2  = ((g1 >>> 46) ^ (g2 << 18))
    g1  = ((g0 >>> 55) ^ (g1 <<  9)) & M55
    g0 &= M55
    let u: Array<Int64> = zz
    let H: Array<Int64> = Array<Int64>(10)
    implMulw(u, f0, g0, H, 0)
    // H(0)       55/54 bits
    implMulw(u, f2, g2, H, 2)
    // H(INF)     55/50 bits
    let t0: Int64 = f0 ^ f1 ^ f2
    let t1: Int64 = g0 ^ g1 ^ g2
    implMulw(u, t0, t1, H, 4)
    // H(1)       55/54 bits
    let t2: Int64 = (f1 << 1) ^ (f2 << 2)
    let t3: Int64 = (g1 << 1) ^ (g2 << 2)
    implMulw(u, f0 ^ t2, g0 ^ t3, H, 6)
    // H(t)       55/56 bits
    implMulw(u, t0 ^ t2, t1 ^ t3, H, 8)
    // H(t + 1)   55/56 bits
    let t4: Int64 = H[6] ^ H[8]
    let t5: Int64 = H[7] ^ H[9]
    //        assert t5 >>> 55 == 0;
    // Calculate V
    lculate V        long v0 =      (t4 << 1) ^ H[6]
    let v1: Int64 = t4 ^ (t5 << 1) ^ H[7]
    let v2: Int64 = t5
    // Calculate U
    lculate U        long u0 = H[0]
    let u1: Int64 = H[1] ^ H[0] ^ H[4]
    let u2: Int64 = H[1] ^ H[5]
    // Calculate W
    lculate W        long w0 = u0 ^ v0 ^ (H[2] << 4) ^ (H[2] << 1)
    let w1: Int64 = u1 ^ v1 ^ (H[3] << 4) ^ (H[3] << 1)
    let w2: Int64 = u2 ^ v2
    // Propagate carries
    e carries        w1 ^= (w0 >>> 55)
    w0 &= M55
    w2 ^= (w1 >>> 55)
    w1 &= M55
    //        assert (w0 & 1L) == 0;
    // Divide W by t
    de W by t        w0 = (w0 >>> 1) ^ ((w1 & 1L) << 54)
    w1 = (w1 >>> 1) ^ ((w2 & 1L) << 54)
    w2 = (w2 >>> 1)
    // Divide W by (t + 1)
    y (t + 1)        w0 ^= (w0 << 1)
    w0 ^= (w0 << 2)
    w0 ^= (w0 << 4)
    w0 ^= (w0 << 8)
    w0 ^= (w0 << 16)
    w0 ^= (w0 << 32)
    w0 &= M55
    w1 ^= (w0 >>> 54)
    w1 ^= (w1 << 1)
    w1 ^= (w1 << 2)
    w1 ^= (w1 << 4)
    w1 ^= (w1 << 8)
    w1 ^= (w1 << 16)
    w1 ^= (w1 << 32)
    w1 &= M55
    w2 ^= (w1 >>> 54)
    w2 ^= (w2 << 1)
    w2 ^= (w2 << 2)
    w2 ^= (w2 << 4)
    w2 ^= (w2 << 8)
    w2 ^= (w2 << 16)
    w2 ^= (w2 << 32)
    //        assert w2 >>> 52 == 0;
    zz[0] = u0
    zz[1] = u1 ^ w0      ^ H[2]
    zz[2] = u2 ^ w1 ^ w0 ^ H[3]
    zz[3] =      w2 ^ w1
    zz[4] =           w2 ^ H[2]
    zz[5] =                H[3]
    implCompactExt(zz)
    }

    static public func implMulw(u: Array<Int64>, x: Int64, y: Int64, z: Array<Int64>, zOff: Int64) {
    //        assert x >>> 56 == 0;
    //        assert y >>> 56 == 0;
    //      u[0] = 0;
    u[1] = y
    u[2] = u[1] << 1
    u[3] = u[2] ^  y
    u[4] = u[2] << 1
    u[5] = u[4] ^  y
    u[6] = u[3] << 1
    u[7] = u[6] ^  y
    let j: Int64 = x.toInt64()
    long g, h = 0, l = u[j & 3]
    let k: Int64 = 47
    while (true) {
        j  = (int)(x >>> k)
        g  = u[j & 7]               ^ u[(j >>> 3) & 7] << 3               ^ u[(j >>> 6) & 7] << 6
        l ^= (g <<   k)
        h ^= (g >>> -k)
        if (!((k -= 9) > 0)) {
            break
        }
    }
    //        assert h >>> 47 == 0;
    z[zOff    ] = l & M55
    z[zOff + 1] = (l >>> 55) ^ (h << 9)
    }

    static public func implSquare(x: Array<Int64>, zz: Array<Int64>) {
    Interleave.expand64To128(x, 0, 3, zz, 0)
    }

}