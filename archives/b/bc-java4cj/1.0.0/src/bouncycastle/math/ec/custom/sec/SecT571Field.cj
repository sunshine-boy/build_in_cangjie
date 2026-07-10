// SecT571Field.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecT571Field
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::raw::Interleave
use bouncycastle::math::raw::Nat
use bouncycastle::math::raw::Nat576
use std::math

class SecT571Field {

    static public func add(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    for (i in 0..9) {
        z[i] = x[i] ^ y[i]
    }
    }

    static public func addBothTo(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    for (i in 0..9) {
        z[i] ^= x[i] ^ y[i]
    }
    }

    static public func addExt(xx: Array<Int64>, yy: Array<Int64>, zz: Array<Int64>) {
    for (i in 0..18) {
        zz[i] = xx[i] ^ yy[i]
    }
    }

    static public func addOne(x: Array<Int64>, z: Array<Int64>) {
    z[0] = x[0] ^ 1L
    for (i in 0..9) {
        z[i] = x[i]
    }
    }

    static public func addTo(x: Array<Int64>, z: Array<Int64>) {
    for (i in 0..9) {
        z[i] ^= x[i]
    }
    }

    static public func fromBigInteger(x: BigInt): Array<Int64> {
    return Nat.fromBigInteger64(571, x)
    }

    static public func halfTrace(x: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat576.createExt64()
    Nat576.copy64(x, z)
    for (i in 0..571) {
        implSquare(z, tt)
        reduce(tt, z)
        implSquare(z, tt)
        reduce(tt, z)
        addTo(x, z)
    }
    }

    static public func invert(x: Array<Int64>, z: Array<Int64>) {
    if (Nat576.isZero64(x))        {
            throw new IllegalStateException() {
    }
    // Itoh-Tsujii inversion with bases { 2, 3, 5 }
    2, 3, 5 }

        long[] t0 = Nat576.create64();
        long[] t1 = Nat576.create64();
        long[] t2 = Nat576.create64();

        square(x, t2);

        // 5 | 570
        square(t2, t0);
        square(t0, t1);
        multiply(t0, t1, t0);
        squareN(t0, 2, t1);
        multiply(t0, t1, t0);
        multiply(t0, t2, t0);

        // 3 | 114
        squareN(t0, 5, t1);
        multiply(t0, t1, t0);
        squareN(t1, 5, t1);
        multiply(t0, t1, t0);

        // 2 | 38
        squareN(t0, 15, t1);
        multiply(t0, t1, t2);

        // ! {2,3,5} | 19
        squareN(t2, 30, t0);
        squareN(t0, 30, t1);
        multiply(t0, t1, t0);

        // 3 | 9
        squareN(t0, 60, t1);
        multiply(t0, t1, t0);
        squareN(t1, 60, t1);
        multiply(t0, t1, t0);

        // 3 | 3
        squareN(t0, 180, t1);
        multiply(t0, t1, t0);
        squareN(t1, 180, t1);
        multiply(t0, t1, t0);

        multiply(t0, t2, z)
    }

    static public func multiply(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat576.createExt64()
    implMultiply(x, y, tt)
    reduce(tt, z)
    }

    static public func multiplyAddToExt(x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>) {
    let tt: Array<Int64> = Nat576.createExt64()
    implMultiply(x, y, tt)
    addExt(zz, tt, zz)
    }

    static public func multiplyPrecomp(x: Array<Int64>, precomp: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat576.createExt64()
    implMultiplyPrecomp(x, precomp, tt)
    reduce(tt, z)
    }

    static public func multiplyPrecompAddToExt(x: Array<Int64>, precomp: Array<Int64>, zz: Array<Int64>) {
    let tt: Array<Int64> = Nat576.createExt64()
    implMultiplyPrecomp(x, precomp, tt)
    addExt(zz, tt, zz)
    }

    static public func precompMultiplicand(x: Array<Int64>): Array<Int64> {
    // * Precompute table of all 4-bit products of x (first section)
    // int len = 9 << 4;
    let t: Array<Int64> = Array<Int64>(len << 1)
    Array::copyOf(x,  9)
    //        reduce5(t, 9);
    let tOff: Int64 = 0
    var i = 7
    while (i > 0) {
        tOff += 18
        Nat.shiftUpBit64(9, t, tOff >>> 1, 0L, t, tOff)
        reduce5(t, tOff)
        add(t, 9, t, tOff, t, tOff + 9)
        --i
    }
    // * Second section with all 4-bit products of x shifted 4 bits
    // Nat.shiftUpBits64(len, t, 0, 4, 0L, t, len);
    return t
    }

    static public func reduce(xx: Array<Int64>, z: Array<Int64>) {
    let xx09: Int64 = xx[9]
    let u: Int64 = xx[17], v = xx09
    xx09  = v ^ (u >>> 59) ^ (u >>> 57) ^ (u >>> 54) ^ (u >>> 49)
    v = xx[8] ^ (u <<   5) ^ (u <<   7) ^ (u <<  10) ^ (u <<  15)
    var i = 16
    while (i >= 10) {
        u = xx[i]
        z[i - 8]  = v ^ (u >>> 59) ^ (u >>> 57) ^ (u >>> 54) ^ (u >>> 49)
        v = xx[i - 9] ^ (u <<   5) ^ (u <<   7) ^ (u <<  10) ^ (u <<  15)
        --i
    }
    u = xx09
    z[1]  = v ^ (u >>> 59) ^ (u >>> 57) ^ (u >>> 54) ^ (u >>> 49)
    v = xx[0] ^ (u <<   5) ^ (u <<   7) ^ (u <<  10) ^ (u <<  15)
    let x08: Int64 = z[8]
    let t: Int64 = x08 >>> 59
    z[0]     = v ^ t ^ (t << 2) ^ (t << 5) ^ (t << 10)
    z[8]     = x08 & M59
    }

    static public func reduce5(z: Array<Int64>, zOff: Int64) {
    let z8: Int64 = z[zOff + 8], t = z8 >>> 59
    z[zOff    ] ^= t ^ (t << 2) ^ (t << 5) ^ (t << 10)
    z[zOff + 8]  = z8 & M59
    }

    static public func sqrt(x: Array<Int64>, z: Array<Int64>) {
    let evn: Array<Int64> = Nat576.create64(), odd = Nat576.create64()
    let pos: Int64 = 0
    for (i in 0..4) {
        let u0: Int64 = Interleave.unshuffle(x[pos++])
        let u1: Int64 = Interleave.unshuffle(x[pos++])
        evn[i] = (u0 & 0x00000000FFFFFFFFL) | (u1 << 32)
        odd[i] = (u0 >>> 32) | (u1 & 0xFFFFFFFF00000000L)
    }
    {
            long u0 = Interleave.unshuffle(x[pos]);
            evn[4] = (u0 & 0x00000000FFFFFFFFL);
            odd[4] = (u0 >>> 32);
        }
    multiply(odd, ROOT_Z, z)
    add(z, evn, z)
    }

    static public func square(x: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat576.createExt64()
    implSquare(x, tt)
    reduce(tt, z)
    }

    static public func squareAddToExt(x: Array<Int64>, zz: Array<Int64>) {
    let tt: Array<Int64> = Nat576.createExt64()
    implSquare(x, tt)
    addExt(zz, tt, zz)
    }

    static public func squareN(x: Array<Int64>, n: Int64, z: Array<Int64>) {
    //        assert n > 0;
    let tt: Array<Int64> = Nat576.createExt64()
    implSquare(x, tt)
    reduce(tt, z)
    while (--n > 0)        {
            implSquare(z, tt);
            reduce(tt, z) {
    }
    }

    static public func trace(x: Array<Int64>): Int64 {
    // Non-zero-trace bits: 0, 561, 569
    561, 569        return (int)(x[0] ^ (x[8] >>> 49) ^ (x[8] >>> 57)) & 1
    }

    static public func implMultiply(x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>) {
    //        long[] precomp = precompMultiplicand(y);
    //
    //        implMultiplyPrecomp(x, precomp, zz);
    let u: Array<Int64> = Array<Int64>(16)
    for (i in 0..9) {
        implMulwAcc(u, x[i], y[i], zz, i << 1)
    }
    let v0: Int64 = zz[0], v1 = zz[1]
    v0 ^= zz[ 2]
    zz[1] = v0 ^ v1
    v1 ^= zz[ 3]
    v0 ^= zz[ 4]
    zz[2] = v0 ^ v1
    v1 ^= zz[ 5]
    v0 ^= zz[ 6]
    zz[3] = v0 ^ v1
    v1 ^= zz[ 7]
    v0 ^= zz[ 8]
    zz[4] = v0 ^ v1
    v1 ^= zz[ 9]
    v0 ^= zz[10]
    zz[5] = v0 ^ v1
    v1 ^= zz[11]
    v0 ^= zz[12]
    zz[6] = v0 ^ v1
    v1 ^= zz[13]
    v0 ^= zz[14]
    zz[7] = v0 ^ v1
    v1 ^= zz[15]
    v0 ^= zz[16]
    zz[8] = v0 ^ v1
    v1 ^= zz[17]
    let w: Int64 = v0 ^ v1
    zz[ 9] = zz[0] ^ w
    zz[10] = zz[1] ^ w
    zz[11] = zz[2] ^ w
    zz[12] = zz[3] ^ w
    zz[13] = zz[4] ^ w
    zz[14] = zz[5] ^ w
    zz[15] = zz[6] ^ w
    zz[16] = zz[7] ^ w
    zz[17] = zz[8] ^ w
    implMulwAcc(u, x[0] ^ x[1], y[0] ^ y[1], zz,  1)
    implMulwAcc(u, x[0] ^ x[2], y[0] ^ y[2], zz,  2)
    implMulwAcc(u, x[0] ^ x[3], y[0] ^ y[3], zz,  3)
    implMulwAcc(u, x[1] ^ x[2], y[1] ^ y[2], zz,  3)
    implMulwAcc(u, x[0] ^ x[4], y[0] ^ y[4], zz,  4)
    implMulwAcc(u, x[1] ^ x[3], y[1] ^ y[3], zz,  4)
    implMulwAcc(u, x[0] ^ x[5], y[0] ^ y[5], zz,  5)
    implMulwAcc(u, x[1] ^ x[4], y[1] ^ y[4], zz,  5)
    implMulwAcc(u, x[2] ^ x[3], y[2] ^ y[3], zz,  5)
    implMulwAcc(u, x[0] ^ x[6], y[0] ^ y[6], zz,  6)
    implMulwAcc(u, x[1] ^ x[5], y[1] ^ y[5], zz,  6)
    implMulwAcc(u, x[2] ^ x[4], y[2] ^ y[4], zz,  6)
    implMulwAcc(u, x[0] ^ x[7], y[0] ^ y[7], zz,  7)
    implMulwAcc(u, x[1] ^ x[6], y[1] ^ y[6], zz,  7)
    implMulwAcc(u, x[2] ^ x[5], y[2] ^ y[5], zz,  7)
    implMulwAcc(u, x[3] ^ x[4], y[3] ^ y[4], zz,  7)
    implMulwAcc(u, x[0] ^ x[8], y[0] ^ y[8], zz,  8)
    implMulwAcc(u, x[1] ^ x[7], y[1] ^ y[7], zz,  8)
    implMulwAcc(u, x[2] ^ x[6], y[2] ^ y[6], zz,  8)
    implMulwAcc(u, x[3] ^ x[5], y[3] ^ y[5], zz,  8)
    implMulwAcc(u, x[1] ^ x[8], y[1] ^ y[8], zz,  9)
    implMulwAcc(u, x[2] ^ x[7], y[2] ^ y[7], zz,  9)
    implMulwAcc(u, x[3] ^ x[6], y[3] ^ y[6], zz,  9)
    implMulwAcc(u, x[4] ^ x[5], y[4] ^ y[5], zz,  9)
    implMulwAcc(u, x[2] ^ x[8], y[2] ^ y[8], zz, 10)
    implMulwAcc(u, x[3] ^ x[7], y[3] ^ y[7], zz, 10)
    implMulwAcc(u, x[4] ^ x[6], y[4] ^ y[6], zz, 10)
    implMulwAcc(u, x[3] ^ x[8], y[3] ^ y[8], zz, 11)
    implMulwAcc(u, x[4] ^ x[7], y[4] ^ y[7], zz, 11)
    implMulwAcc(u, x[5] ^ x[6], y[5] ^ y[6], zz, 11)
    implMulwAcc(u, x[4] ^ x[8], y[4] ^ y[8], zz, 12)
    implMulwAcc(u, x[5] ^ x[7], y[5] ^ y[7], zz, 12)
    implMulwAcc(u, x[5] ^ x[8], y[5] ^ y[8], zz, 13)
    implMulwAcc(u, x[6] ^ x[7], y[6] ^ y[7], zz, 13)
    implMulwAcc(u, x[6] ^ x[8], y[6] ^ y[8], zz, 14)
    implMulwAcc(u, x[7] ^ x[8], y[7] ^ y[8], zz, 15)
    }

    static public func implMultiplyPrecomp(x: Array<Int64>, precomp: Array<Int64>, zz: Array<Int64>) {
    let MASK: Int64 = 0xF
    // * Lopez-Dahab algorithm
    // for (int k = 56; k >= 0; k -= 8)        {
            for (int j = 1; j < 9; j += 2)
            {
                int aVal = (int)(x[j] >>> k);
                int u = aVal & MASK;
                int v = (aVal >>> 4) & MASK;
                addBothTo(precomp, 9 * u, precomp, 9 * (v + 16), zz, j - 1);
            }
            Nat.shiftUpBits64(16, zz, 0, 8, 0L);
        }
    var k = 56
    while (k >= 0) {
        for (j in 0..9) {
            let aVal: Int64 = (x[j] >>> k).toInt64()
            let u: Int64 = aVal & MASK
            let v: Int64 = (aVal >>> 4) & MASK
            addBothTo(precomp, 9 * u, precomp, 9 * (v + 16), zz, j)
        }
        if (k > 0)            {
                Nat.shiftUpBits64(18, zz, 0, 8, 0L) {
        }
        k -= 8
    }
    }

    static public func implMulwAcc(u: Array<Int64>, x: Int64, y: Int64, z: Array<Int64>, zOff: Int64) {
    let h: Int64 = 0, m = x, n = y
    //      u[0] = 0;
    u[0] = 0
    u[1] = y
    for (i in 0..16) {
        u[i    ] = u[i >>> 1] << 1
        u[i + 1] = u[i      ] ^  y
        // Interleave "repair" steps here for performance
        r performance            m = (m & 0xFEFEFEFEFEFEFEFEL) >>> 1
        h ^= m & (n >> 63)
        n <<= 1
    }
    let j: Int64 = x.toInt64()
    long g, l = u[j & 15]                  ^ u[(j >>> 4) & 15] << 4
    let k: Int64 = 56
    while (true) {
        j  = (int)(x >>> k)
        g  = u[j & 15]               ^ u[(j >>> 4) & 15] << 4
        l ^= (g << k)
        h ^= (g >>> -k)
        if (!((k -= 8) > 0)) {
            break
        }
    }
    //        assert h >>> 63 == 0;
    z[zOff    ] ^= l
    z[zOff + 1] ^= h
    }

    static public func implSquare(x: Array<Int64>, zz: Array<Int64>) {
    Interleave.expand64To128(x, 0, 9, zz,  0)
    }

}