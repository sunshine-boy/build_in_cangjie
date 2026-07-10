// SecT131Field.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecT131Field
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::raw::Interleave
use bouncycastle::math::raw::Nat
use bouncycastle::math::raw::Nat192
use std::math

class SecT131Field {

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
    return Nat.fromBigInteger64(131, x)
    }

    static public func halfTrace(x: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat.create64(5)
    Nat192.copy64(x, z)
    for (i in 0..131) {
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
    // Itoh-Tsujii inversion
    inversion        long[] t0 = Nat192.create64()
    let t1: Array<Int64> = Nat192.create64()
    square(x, t0)
    multiply(t0, x, t0)
    squareN(t0, 2, t1)
    multiply(t1, t0, t1)
    squareN(t1, 4, t0)
    multiply(t0, t1, t0)
    squareN(t0, 8, t1)
    multiply(t1, t0, t1)
    squareN(t1, 16, t0)
    multiply(t0, t1, t0)
    squareN(t0, 32, t1)
    multiply(t1, t0, t1)
    square(t1, t1)
    multiply(t1, x, t1)
    squareN(t1, 65, t0)
    multiply(t0, t1, t0)
    square(t0, z)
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
    let x0: Int64 = xx[0], x1 = xx[1], x2 = xx[2], x3 = xx[3], x4 = xx[4]
    x1 ^= (x4 <<  61) ^ (x4 <<  63)
    x2 ^= (x4 >>>  3) ^ (x4 >>>  1) ^ x4 ^ (x4 <<   5)
    x3 ^=                                  (x4 >>> 59)
    x0 ^= (x3 <<  61) ^ (x3 <<  63)
    x1 ^= (x3 >>>  3) ^ (x3 >>>  1) ^ x3 ^ (x3 <<   5)
    x2 ^=                                  (x3 >>> 59)
    let t: Int64 = x2 >>> 3
    z[0]   = x0 ^ t ^ (t << 2) ^ (t << 3) ^ (t <<   8)
    z[1]   = x1                           ^ (t >>> 56)
    z[2]   = x2 & M03
    }

    static public func reduce61(z: Array<Int64>, zOff: Int64) {
    let z2: Int64 = z[zOff + 2], t = z2 >>> 3
    z[zOff    ] ^= t ^ (t << 2) ^ (t << 3) ^ (t <<   8)
    z[zOff + 1] ^=                           (t >>> 56)
    z[zOff + 2]  = z2 & M03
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
    let tt: Array<Int64> = Nat.create64(5)
    implSquare(x, tt)
    reduce(tt, z)
    }

    static public func squareAddToExt(x: Array<Int64>, zz: Array<Int64>) {
    let tt: Array<Int64> = Nat.create64(5)
    implSquare(x, tt)
    addExt(zz, tt, zz)
    }

    static public func squareN(x: Array<Int64>, n: Int64, z: Array<Int64>) {
    //        assert n > 0;
    let tt: Array<Int64> = Nat.create64(5)
    implSquare(x, tt)
    reduce(tt, z)
    while (--n > 0)        {
            implSquare(z, tt);
            reduce(tt, z) {
    }
    }

    static public func trace(x: Array<Int64>): Int64 {
    // Non-zero-trace bits: 0, 123, 129
    123, 129        return (int)(x[0] ^ (x[1] >>> 59) ^ (x[2] >>> 1)) & 1
    }

    static public func implCompactExt(zz: Array<Int64>) {
    let z0: Int64 = zz[0], z1 = zz[1], z2 = zz[2], z3 = zz[3], z4 = zz[4], z5 = zz[5]
    zz[0] =  z0         ^ (z1 << 44)
    zz[1] = (z1 >>> 20) ^ (z2 << 24)
    zz[2] = (z2 >>> 40) ^ (z3 <<  4)                            ^ (z4 << 48)
    zz[3] = (z3 >>> 60) ^ (z5 << 28)              ^ (z4 >>> 16)
    zz[4] = (z5 >>> 36)
    zz[5] = 0
    }

    static public func implMultiply(x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>) {
    // * "Five-way recursion" as described in "Batch binary Edwards", Daniel J. Bernstein.
    // long f0 = x[0], f1 = x[1], f2 = x[2];
    f2  = ((f1 >>> 24) ^ (f2 << 40)) & M44
    f1  = ((f0 >>> 44) ^ (f1 << 20)) & M44
    f0 &= M44
    let g0: Int64 = y[0], g1 = y[1], g2 = y[2]
    g2  = ((g1 >>> 24) ^ (g2 << 40)) & M44
    g1  = ((g0 >>> 44) ^ (g1 << 20)) & M44
    g0 &= M44
    let u: Array<Int64> = zz
    let H: Array<Int64> = Array<Int64>(10)
    implMulw(u, f0, g0, H, 0)
    // H(0)       44/43 bits
    implMulw(u, f2, g2, H, 2)
    // H(INF)     44/41 bits
    let t0: Int64 = f0 ^ f1 ^ f2
    let t1: Int64 = g0 ^ g1 ^ g2
    implMulw(u, t0, t1, H, 4)
    // H(1)       44/43 bits
    let t2: Int64 = (f1 << 1) ^ (f2 << 2)
    let t3: Int64 = (g1 << 1) ^ (g2 << 2)
    implMulw(u, f0 ^ t2, g0 ^ t3, H, 6)
    // H(t)       44/45 bits
    implMulw(u, t0 ^ t2, t1 ^ t3, H, 8)
    // H(t + 1)   44/45 bits
    let t4: Int64 = H[6] ^ H[8]
    let t5: Int64 = H[7] ^ H[9]
    //    assert t5 >>> 44 == 0;
    == 0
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
    e carries        w1 ^= (w0 >>> 44)
    w0 &= M44
    w2 ^= (w1 >>> 44)
    w1 &= M44
    //     assert (w0 & 1L) == 0;
    = 0
    // Divide W by t
    de W by t        w0 = (w0 >>> 1) ^ ((w1 & 1L) << 43)
    w1 = (w1 >>> 1) ^ ((w2 & 1L) << 43)
    w2 = (w2 >>> 1)
    // Divide W by (t + 1)
    y (t + 1)        w0 ^= (w0 << 1)
    w0 ^= (w0 << 2)
    w0 ^= (w0 << 4)
    w0 ^= (w0 << 8)
    w0 ^= (w0 << 16)
    w0 ^= (w0 << 32)
    w0 &= M44
    w1 ^= (w0 >>> 43)
    w1 ^= (w1 << 1)
    w1 ^= (w1 << 2)
    w1 ^= (w1 << 4)
    w1 ^= (w1 << 8)
    w1 ^= (w1 << 16)
    w1 ^= (w1 << 32)
    w1 &= M44
    w2 ^= (w1 >>> 43)
    w2 ^= (w2 << 1)
    w2 ^= (w2 << 2)
    w2 ^= (w2 << 4)
    w2 ^= (w2 << 8)
    w2 ^= (w2 << 16)
    w2 ^= (w2 << 32)
    //      assert w2 >>> 42 == 0;
    0
    zz[0] = u0
    zz[1] = u1 ^ w0      ^ H[2]
    zz[2] = u2 ^ w1 ^ w0 ^ H[3]
    zz[3] =      w2 ^ w1
    zz[4] =           w2 ^ H[2]
    zz[5] =                H[3]
    implCompactExt(zz)
    }

    static public func implMulw(u: Array<Int64>, x: Int64, y: Int64, z: Array<Int64>, zOff: Int64) {
    //        assert x >>> 45 == 0;
    //        assert y >>> 45 == 0;
    //      u[0] = 0;
    u[1] = y
    u[2] = u[1] << 1
    u[3] = u[2] ^  y
    u[4] = u[2] << 1
    u[5] = u[4] ^  y
    u[6] = u[3] << 1
    u[7] = u[6] ^  y
    let j: Int64 = x.toInt64()
    long g, h = 0, l = u[j & 7]                         ^ u[(j >>>  3) & 7] <<  3                         ^ u[(j >>>  6) & 7] <<  6                         ^ u[(j >>>  9) & 7] <<  9                         ^ u[(j >>> 12) & 7] << 12
    let k: Int64 = 30
    while (true) {
        j  = (int)(x >>> k)
        g  = u[j & 7]               ^ u[(j >>>  3) & 7] <<  3               ^ u[(j >>>  6) & 7] <<  6               ^ u[(j >>>  9) & 7] <<  9               ^ u[(j >>> 12) & 7] << 12
        l ^= (g <<   k)
        h ^= (g >>> -k)
        if (!((k -= 15) > 0)) {
            break
        }
    }
    //        assert h >>> 25 == 0;
    z[zOff    ] = l & M44
    z[zOff + 1] = (l >>> 44) ^ (h << 20)
    }

    static public func implSquare(x: Array<Int64>, zz: Array<Int64>) {
    Interleave.expand64To128(x, 0, 2, zz, 0)
    zz[4] = Interleave.expand8to16((int)x[2]) & 0xFFFFFFFFL
    }

}