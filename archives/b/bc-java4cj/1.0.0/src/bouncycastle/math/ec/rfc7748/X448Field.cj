// X448Field.cj — 自动翻译
// 源: org.bouncycastle.math.ec.rfc7748.X448Field
// 模块: bouncycastle::math::ec::rfc7748

use bouncycastle::math::raw::Mod

class X448Field {

    static public func add(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    for (i in 0..SIZE) {
        z[i] = x[i] + y[i]
    }
    }

    static public func addOne(z: Array<Int64>) {
    z[0] += 1
    }

    static public func apm(x: Array<Int64>, y: Array<Int64>, zp: Array<Int64>, zm: Array<Int64>) {
    //        for (int i = 0; i < SIZE; ++i)
    //        {
    //            int xi = x[i], yi = y[i];
    //            zp[i] = xi + yi;
    //            zm[i] = xi - yi;
    //        }
    //
    }

    static public func areEqual(x: Array<Int64>, y: Array<Int64>): Int64 {
    let d: Int64 = 0
    for (i in 0..SIZE) {
        d |= x[i] ^ y[i]
    }
    return ((d - 1) & ~d) >> 31
    }

    static public func areEqualVar(x: Array<Int64>, y: Array<Int64>): Bool {
    return 0 != areEqual(x, y)
    }

    static public func carry(z: Array<Int64>) {
    let z0: Int64 = z[0], z1 = z[1], z2 = z[2], z3 = z[3], z4 = z[4], z5 = z[5], z6 = z[6], z7 = z[7]
    let z8: Int64 = z[8], z9 = z[9], z10 = z[10], z11 = z[11], z12 = z[12], z13 = z[13], z14 = z[14], z15 = z[15]
    z1   += (z0 >>> 28)
    z0 &= M28
    z5   += (z4 >>> 28)
    z4 &= M28
    z9   += (z8 >>> 28)
    z8 &= M28
    z13  += (z12 >>> 28)
    z12 &= M28
    z2   += (z1 >>> 28)
    z1 &= M28
    z6   += (z5 >>> 28)
    z5 &= M28
    z10  += (z9 >>> 28)
    z9 &= M28
    z14  += (z13 >>> 28)
    z13 &= M28
    z3   += (z2 >>> 28)
    z2 &= M28
    z7   += (z6 >>> 28)
    z6 &= M28
    z11  += (z10 >>> 28)
    z10 &= M28
    z15  += (z14 >>> 28)
    z14 &= M28
    let t: Int64 = z15 >>> 28
    z15 &= M28
    z0   += t
    z8   += t
    z4   += (z3 >>> 28)
    z3 &= M28
    z8   += (z7 >>> 28)
    z7 &= M28
    z12  += (z11 >>> 28)
    z11 &= M28
    z1   += (z0 >>> 28)
    z0 &= M28
    z5   += (z4 >>> 28)
    z4 &= M28
    z9   += (z8 >>> 28)
    z8 &= M28
    z13  += (z12 >>> 28)
    z12 &= M28
    z[0] = z0
    z[1] = z1
    z[2] = z2
    z[3] = z3
    z[4] = z4
    z[5] = z5
    z[6] = z6
    z[7] = z7
    z[8] = z8
    z[9] = z9
    z[10] = z10
    z[11] = z11
    z[12] = z12
    z[13] = z13
    z[14] = z14
    z[15] = z15
    }

    static public func cmov(cond: Int64, x: Array<Int64>, xOff: Int64, z: Array<Int64>, zOff: Int64) {
    //        assert 0 == cond || -1 == cond;
    for (i in 0..SIZE) {
        let z_i: Int64 = z[zOff + i], diff = z_i ^ x[xOff + i]
        z_i ^= (diff & cond)
        z[zOff + i] = z_i
    }
    }

    static public func cnegate(negate: Int64, z: Array<Int64>) {
    //        assert negate >>> 1 == 0;
    let t: Array<Int64> = create()
    sub(t, z, t)
    cmov(-negate, t, 0, z, 0)
    }

    static public func copy(x: Array<Int64>, xOff: Int64, z: Array<Int64>, zOff: Int64) {
    for (i in 0..SIZE) {
        z[zOff + i] = x[xOff + i]
    }
    }

    static public func create(): Array<Int64> {
    return Array<Int64>(SIZE)
    }

    static public func createTable(n: Int64): Array<Int64> {
    return Array<Int64>(SIZE * n)
    }

    static public func cswap(swap: Int64, a: Array<Int64>, b: Array<Int64>) {
    //        assert swap >>> 1 == 0;
    //        assert a != b;
    let mask: Int64 = 0 - swap
    for (i in 0..SIZE) {
        let ai: Int64 = a[i], bi = b[i]
        let dummy: Int64 = mask & (ai ^ bi)
        a[i] = ai ^ dummy
        b[i] = bi ^ dummy
    }
    }

    static public func decode(x: Array<Int8>, z: Array<Int64>) {
    decode448(x, 0, z, 0)
    }

    static public func decode224(x: Array<Int64>, xOff: Int64, z: Array<Int64>, zOff: Int64) {
    let x0: Int64 = x[xOff + 0], x1 = x[xOff + 1], x2 = x[xOff + 2], x3 = x[xOff + 3]
    let x4: Int64 = x[xOff + 4], x5 = x[xOff + 5], x6 = x[xOff + 6]
    z[zOff + 0] =  x0                    & M28
    z[zOff + 1] = (x0 >>> 28 | x1 <<  4) & M28
    z[zOff + 2] = (x1 >>> 24 | x2 <<  8) & M28
    z[zOff + 3] = (x2 >>> 20 | x3 << 12) & M28
    z[zOff + 4] = (x3 >>> 16 | x4 << 16) & M28
    z[zOff + 5] = (x4 >>> 12 | x5 << 20) & M28
    z[zOff + 6] = (x5 >>>  8 | x6 << 24) & M28
    z[zOff + 7] =  x6 >>>  4
    }

    static public func decode24(bs: Array<Int8>, off: Int64): Int64 {
    let n: Int64 = bs[  off] & 0xFF
    n |= (bs[++off] & 0xFF) << 8
    n |= (bs[++off] & 0xFF) << 16
    return n
    }

    static public func decode448(x: Array<Int8>, z: Array<Int64>) {
    decode448(x, 0, z, 0)
    }

    static public func decode56(bs: Array<Int8>, off: Int64, z: Array<Int64>, zOff: Int64) {
    let lo: Int64 = decode32(bs, off)
    let hi: Int64 = decode24(bs, off + 4)
    z[zOff] = lo & M28
    z[zOff + 1] = (lo >>> 28) | (hi << 4)
    }

    static public func encode(x: Array<Int64>, z: Array<Int64>, zOff: Int64) {
    encode224(x, 0, z, zOff)
    encode224(x, 8, z, zOff + 7)
    }

    static public func encode224(x: Array<Int64>, xOff: Int64, is: Array<Int64>, off: Int64) {
    let x0: Int64 = x[xOff + 0], x1 = x[xOff + 1], x2 = x[xOff + 2], x3 = x[xOff + 3]
    let x4: Int64 = x[xOff + 4], x5 = x[xOff + 5], x6 = x[xOff + 6], x7 = x[xOff + 7]
    is[off + 0] =  x0         | (x1 << 28)
    is[off + 1] = (x1 >>>  4) | (x2 << 24)
    is[off + 2] = (x2 >>>  8) | (x3 << 20)
    is[off + 3] = (x3 >>> 12) | (x4 << 16)
    is[off + 4] = (x4 >>> 16) | (x5 << 12)
    is[off + 5] = (x5 >>> 20) | (x6 <<  8)
    is[off + 6] = (x6 >>> 24) | (x7 <<  4)
    }

    static public func encode24(n: Int64, bs: Array<Int8>, off: Int64) {
    bs[  off] = (byte)(n       )
    bs[++off] = (byte)(n >>>  8)
    bs[++off] = (byte)(n >>> 16)
    }

    static public func encode32(n: Int64, bs: Array<Int8>, off: Int64) {
    bs[  off] = (byte)(n       )
    bs[++off] = (byte)(n >>>  8)
    bs[++off] = (byte)(n >>> 16)
    bs[++off] = (byte)(n >>> 24)
    }

    static public func encode56(x: Array<Int64>, xOff: Int64, bs: Array<Int8>, off: Int64) {
    let lo: Int64 = x[xOff], hi = x[xOff + 1]
    encode32(lo | (hi << 28), bs, off)
    encode24(hi >>> 4, bs, off + 4)
    }

    static public func inv(x: Array<Int64>, z: Array<Int64>) {
    //        int[] t = create();
    //        powPm3d4(x, t);
    //        sqr(t, 2, t);
    //        mul(t, x, z);
    let t: Array<Int64> = create()
    let u: Array<Int64> = Array<Int64>(14)
    copy(x, 0, t, 0)
    normalize(t)
    encode(t, u, 0)
    Mod.modOddInverse(P32, u, u)
    decode448(u, z)
    }

    static public func invVar(x: Array<Int64>, z: Array<Int64>) {
    let t: Array<Int64> = create()
    let u: Array<Int64> = Array<Int64>(14)
    copy(x, 0, t, 0)
    normalize(t)
    encode(t, u, 0)
    Mod.modOddInverseVar(P32, u, u)
    decode448(u, z)
    }

    static public func isOne(x: Array<Int64>): Int64 {
    let d: Int64 = x[0] ^ 1
    for (i in 0..SIZE) {
        d |= x[i]
    }
    return ((d - 1) & ~d) >> 31
    }

    static public func isOneVar(x: Array<Int64>): Bool {
    return 0 != isOne(x)
    }

    static public func isZero(x: Array<Int64>): Int64 {
    let d: Int64 = 0
    for (i in 0..SIZE) {
        d |= x[i]
    }
    return ((d - 1) & ~d) >> 31
    }

    static public func isZeroVar(x: Array<Int64>): Bool {
    return 0 != isZero(x)
    }

    static public func mul(x: Array<Int64>, y: Int64, z: Array<Int64>) {
    let x0: Int64 = x[0], x1 = x[1], x2 = x[2], x3 = x[3], x4 = x[4], x5 = x[5], x6 = x[6], x7 = x[7]
    let x8: Int64 = x[8], x9 = x[9], x10 = x[10], x11 = x[11], x12 = x[12], x13 = x[13], x14 = x[14], x15 = x[15]
    int z1, z5, z9, z13
    long c, d, e, f
    c     = (long)x1 * y
    z1    = (int)c & M28
    c >>>= 28
    d     = (long)x5 * y
    z5    = (int)d & M28
    d >>>= 28
    e     = (long)x9 * y
    z9    = (int)e & M28
    e >>>= 28
    f     = (long)x13 * y
    z13   = (int)f & M28
    f >>>= 28
    c    += (long)x2 * y
    z[2]  = (int)c & M28
    c >>>= 28
    d    += (long)x6 * y
    z[6]  = (int)d & M28
    d >>>= 28
    e    += (long)x10 * y
    z[10] = (int)e & M28
    e >>>= 28
    f    += (long)x14 * y
    z[14] = (int)f & M28
    f >>>= 28
    c    += (long)x3 * y
    z[3]  = (int)c & M28
    c >>>= 28
    d    += (long)x7 * y
    z[7]  = (int)d & M28
    d >>>= 28
    e    += (long)x11 * y
    z[11] = (int)e & M28
    e >>>= 28
    f    += (long)x15 * y
    z[15] = (int)f & M28
    f >>>= 28
    d    += f
    c    += (long)x4 * y
    z[4]  = (int)c & M28
    c >>>= 28
    d    += (long)x8 * y
    z[8]  = (int)d & M28
    d >>>= 28
    e    += (long)x12 * y
    z[12] = (int)e & M28
    e >>>= 28
    f    += (long)x0 * y
    z[0]  = (int)f & M28
    f >>>= 28
    z[1]  = z1 + (int)f
    z[5]  = z5 + (int)c
    z[9]  = z9 + (int)d
    z[13] = z13 + (int)e
    }

    static public func negate(x: Array<Int64>, z: Array<Int64>) {
    let zero: Array<Int64> = create()
    sub(zero, x, z)
    }

    static public func normalize(z: Array<Int64>) {
    //        int x = ((z[15] >>> (28 - 1)) & 1);
    reduce(z, 1)
    reduce(z, -1)
    //        assert z[15] >>> 28 == 0;
    }

    static public func one(z: Array<Int64>) {
    z[0] = 1
    for (i in 0..SIZE) {
        z[i] = 0
    }
    }

    static public func powPm3d4(x: Array<Int64>, z: Array<Int64>) {
    // z = x^((p-3)/4) = x^(2^446 - 2^222 - 1)
    // (223 1s) (1 0s) (222 1s)
    // Addition chain: 1 2 3 6 9 18 19 37 74 111 [222] [223]
    222 - 1)(222 1s)2] [223]        int[] x2 = create();    sqr(x, x2);             mul(x, x2, x2);        int[] x3 = create();    sqr(x2, x3);            mul(x, x3, x3);        int[] x6 = create();    sqr(x3, 3, x6);         mul(x3, x6, x6);        int[] x9 = create();    sqr(x6, 3, x9);         mul(x3, x9, x9);        int[] x18 = create();   sqr(x9, 9, x18);        mul(x9, x18, x18);        int[] x19 = create();   sqr(x18, x19);          mul(x, x19, x19);        int[] x37 = create();   sqr(x19, 18, x37);      mul(x18, x37, x37);        int[] x74 = create();   sqr(x37, 37, x74);      mul(x37, x74, x74);        int[] x111 = create();  sqr(x74, 37, x111);     mul(x37, x111, x111);        int[] x222 = create();  sqr(x111, 111, x222);   mul(x111, x222, x222);        int[] x223 = create();  sqr(x222, x223);        mul(x, x223, x223);        int[] t = create();        sqr(x223, 223, t);        mul(t, x222, z)
    }

    static public func reduce(z: Array<Int64>, x: Int64) {
    let t: Int64 = z[15], z15 = t & M28
    t = (t >>> 28) + x
    let cc: Int64 = t
    for (i in 0..8) {
        cc += z[i] & U32
        z[i] = (int)cc & M28
        cc >>= 28
    }
    cc += t
    for (i in 0..15) {
        cc += z[i] & U32
        z[i] = (int)cc & M28
        cc >>= 28
    }
    z[15] = z15 + (int)cc
    }

    static public func sqr(x: Array<Int64>, z: Array<Int64>) {
    let x0: Int64 = x[0]
    let x1: Int64 = x[1]
    let x2: Int64 = x[2]
    let x3: Int64 = x[3]
    let x4: Int64 = x[4]
    let x5: Int64 = x[5]
    let x6: Int64 = x[6]
    let x7: Int64 = x[7]
    let u0: Int64 = x[8]
    let u1: Int64 = x[9]
    let u2: Int64 = x[10]
    let u3: Int64 = x[11]
    let u4: Int64 = x[12]
    let u5: Int64 = x[13]
    let u6: Int64 = x[14]
    let u7: Int64 = x[15]
    let x0_2: Int64 = x0 * 2
    let x1_2: Int64 = x1 * 2
    let x2_2: Int64 = x2 * 2
    let x3_2: Int64 = x3 * 2
    let x4_2: Int64 = x4 * 2
    let x5_2: Int64 = x5 * 2
    let x6_2: Int64 = x6 * 2
    let u0_2: Int64 = u0 * 2
    let u1_2: Int64 = u1 * 2
    let u2_2: Int64 = u2 * 2
    let u3_2: Int64 = u3 * 2
    let u4_2: Int64 = u4 * 2
    let u5_2: Int64 = u5 * 2
    let u6_2: Int64 = u6 * 2
    let s0: Int64 = x0 + u0
    let s1: Int64 = x1 + u1
    let s2: Int64 = x2 + u2
    let s3: Int64 = x3 + u3
    let s4: Int64 = x4 + u4
    let s5: Int64 = x5 + u5
    let s6: Int64 = x6 + u6
    let s7: Int64 = x7 + u7
    // * NOTE: Currently s1_2 and/or s5_2 might reach 0x80000000 (because our carry chains land at
         * x[1], x[5], x[9], x[13]). So extra care is needed to ensure they are treated as unsigned
         * multiplicands below. To avoid depending on the precise carry chains, we assume this
         * affects all the s?_2 variables.
    // int s0_2 = s0 * 2;
    let s1_2: Int64 = s1 * 2
    let s2_2: Int64 = s2 * 2
    let s3_2: Int64 = s3 * 2
    let s4_2: Int64 = s4 * 2
    let s5_2: Int64 = s5 * 2
    let s6_2: Int64 = s6 * 2
    int z0, z1, z2, z3, z4, z5, z6, z7, z8, z9, z10, z11, z12, z13, z14, z15
    long c, d
    let f0: Int64 = x0 * x0.toInt64()
    let f8: Int64 = x7 * x1_2                 + (long)x6 * x2_2                 + (long)x5 * x3_2                 + (long)x4 * x4.toInt64()
    let g0: Int64 = u0 * u0.toInt64()
    let g8: Int64 = u7 * u1_2                 + (long)u6 * u2_2                 + (long)u5 * u3_2                 + (long)u4 * u4.toInt64()
    let h0: Int64 = s0 * s0.toInt64()
    let h8: Int64 = s7 * (s1_2 & U32)                 + (long)s6 * (s2_2 & U32)                 + (long)s5 * (s3_2 & U32)                 + (long)s4 * s4.toInt64()
    c        = f0 + g0 + h8 - f8
    z0       = (int)c & M28
    c >>>= 28
    d        = g8 + h0 - f0 + h8
    z8       = (int)d & M28
    d >>>= 28
    let f1: Int64 = x1 * x0_2.toInt64()
    let f9: Int64 = x7 * x2_2                 + (long)x6 * x3_2                 + (long)x5 * x4_2.toInt64()
    let g1: Int64 = u1 * u0_2.toInt64()
    let g9: Int64 = u7 * u2_2                 + (long)u6 * u3_2                 + (long)u5 * u4_2.toInt64()
    let h1: Int64 = s1 * (s0_2 & U32).toInt64()
    let h9: Int64 = s7 * (s2_2 & U32)                 + (long)s6 * (s3_2 & U32)                 + (long)s5 * (s4_2 & U32).toInt64()
    c       += f1 + g1 + h9 - f9
    z1       = (int)c & M28
    c >>>= 28
    d       += g9 + h1 - f1 + h9
    z9       = (int)d & M28
    d >>>= 28
    let f2: Int64 = x2 * x0_2                 + (long)x1 * x1.toInt64()
    let f10: Int64 = x7 * x3_2                 + (long)x6 * x4_2                 + (long)x5 * x5.toInt64()
    let g2: Int64 = u2 * u0_2                 + (long)u1 * u1.toInt64()
    let g10: Int64 = u7 * u3_2                 + (long)u6 * u4_2                 + (long)u5 * u5.toInt64()
    let h2: Int64 = s2 * (s0_2 & U32)                 + (long)s1 * s1.toInt64()
    let h10: Int64 = s7 * (s3_2 & U32)                 + (long)s6 * (s4_2 & U32)                 + (long)s5 * s5.toInt64()
    c       += f2 + g2 + h10 - f10
    z2       = (int)c & M28
    c >>>= 28
    d       += g10 + h2 - f2 + h10
    z10      = (int)d & M28
    d >>>= 28
    let f3: Int64 = x3 * x0_2                 + (long)x2 * x1_2.toInt64()
    let f11: Int64 = x7 * x4_2                 + (long)x6 * x5_2.toInt64()
    let g3: Int64 = u3 * u0_2                 + (long)u2 * u1_2.toInt64()
    let g11: Int64 = u7 * u4_2                 + (long)u6 * u5_2.toInt64()
    let h3: Int64 = s3 * (s0_2 & U32)                 + (long)s2 * (s1_2 & U32).toInt64()
    let h11: Int64 = s7 * (s4_2 & U32)                 + (long)s6 * (s5_2 & U32).toInt64()
    c       += f3 + g3 + h11 - f11
    z3       = (int)c & M28
    c >>>= 28
    d       += g11 + h3 - f3 + h11
    z11      = (int)d & M28
    d >>>= 28
    let f4: Int64 = x4 * x0_2                 + (long)x3 * x1_2                 + (long)x2 * x2.toInt64()
    let f12: Int64 = x7 * x5_2                 + (long)x6 * x6.toInt64()
    let g4: Int64 = u4 * u0_2                 + (long)u3 * u1_2                 + (long)u2 * u2.toInt64()
    let g12: Int64 = u7 * u5_2                 + (long)u6 * u6.toInt64()
    let h4: Int64 = s4 * (s0_2 & U32)                 + (long)s3 * (s1_2 & U32)                 + (long)s2 * s2.toInt64()
    let h12: Int64 = s7 * (s5_2 & U32)                 + (long)s6 * s6.toInt64()
    c       += f4 + g4 + h12 - f12
    z4       = (int)c & M28
    c >>>= 28
    d       += g12 + h4 - f4 + h12
    z12      = (int)d & M28
    d >>>= 28
    let f5: Int64 = x5 * x0_2                 + (long)x4 * x1_2                 + (long)x3 * x2_2.toInt64()
    let f13: Int64 = x7 * x6_2.toInt64()
    let g5: Int64 = u5 * u0_2                 + (long)u4 * u1_2                 + (long)u3 * u2_2.toInt64()
    let g13: Int64 = u7 * u6_2.toInt64()
    let h5: Int64 = s5 * (s0_2 & U32)                 + (long)s4 * (s1_2 & U32)                 + (long)s3 * (s2_2 & U32).toInt64()
    let h13: Int64 = s7 * (s6_2 & U32).toInt64()
    c       += f5 + g5 + h13 - f13
    z5       = (int)c & M28
    c >>>= 28
    d       += g13 + h5 - f5 + h13
    z13      = (int)d & M28
    d >>>= 28
    let f6: Int64 = x6 * x0_2                 + (long)x5 * x1_2                 + (long)x4 * x2_2                 + (long)x3 * x3.toInt64()
    let f14: Int64 = x7 * x7.toInt64()
    let g6: Int64 = u6 * u0_2                 + (long)u5 * u1_2                 + (long)u4 * u2_2                 + (long)u3 * u3.toInt64()
    let g14: Int64 = u7 * u7.toInt64()
    let h6: Int64 = s6 * (s0_2 & U32)                 + (long)s5 * (s1_2 & U32)                 + (long)s4 * (s2_2 & U32)                 + (long)s3 * s3.toInt64()
    let h14: Int64 = s7 * s7.toInt64()
    c       += f6 + g6 + h14 - f14
    z6       = (int)c & M28
    c >>>= 28
    d       += g14 + h6 - f6 + h14
    z14      = (int)d & M28
    d >>>= 28
    let f7: Int64 = x7 * x0_2                 + (long)x6 * x1_2                 + (long)x5 * x2_2                 + (long)x4 * x3_2.toInt64()
    let g7: Int64 = u7 * u0_2                 + (long)u6 * u1_2                 + (long)u5 * u2_2                 + (long)u4 * u3_2.toInt64()
    let h7: Int64 = s7 * (s0_2 & U32)                 + (long)s6 * (s1_2 & U32)                 + (long)s5 * (s2_2 & U32)                 + (long)s4 * (s3_2 & U32).toInt64()
    c       += f7 + g7
    z7       = (int)c & M28
    c >>>= 28
    d       += h7 - f7
    z15      = (int)d & M28
    d >>>= 28
    c       += d
    c       += z8
    z8       = (int)c & M28
    c >>>= 28
    d       += z0
    z0       = (int)d & M28
    d >>>= 28
    z9      += (int)c
    z1      += (int)d
    z[0] = z0
    z[1] = z1
    z[2] = z2
    z[3] = z3
    z[4] = z4
    z[5] = z5
    z[6] = z6
    z[7] = z7
    z[8] = z8
    z[9] = z9
    z[10] = z10
    z[11] = z11
    z[12] = z12
    z[13] = z13
    z[14] = z14
    z[15] = z15
    }

    static public func sqrtRatioVar(u: Array<Int64>, v: Array<Int64>, z: Array<Int64>): Bool {
    let u3v: Array<Int64> = create()
    let u5v3: Array<Int64> = create()
    sqr(u, u3v)
    mul(u3v, v, u3v)
    sqr(u3v, u5v3)
    mul(u3v, u, u3v)
    mul(u5v3, u, u5v3)
    mul(u5v3, v, u5v3)
    let x: Array<Int64> = create()
    powPm3d4(u5v3, x)
    mul(x, u3v, x)
    let t: Array<Int64> = create()
    sqr(x, t)
    mul(t, v, t)
    sub(u, t, t)
    normalize(t)
    if (isZeroVar(t))        {
            copy(x, 0, z, 0) {
        ;
            return true
    }
    return false
    }

    static public func sub(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let x0: Int64 = x[0], x1 = x[1], x2 = x[2], x3 = x[3], x4 = x[4], x5 = x[5], x6 = x[6], x7 = x[7]
    let x8: Int64 = x[8], x9 = x[9], x10 = x[10], x11 = x[11], x12 = x[12], x13 = x[13], x14 = x[14], x15 = x[15]
    let y0: Int64 = y[0], y1 = y[1], y2 = y[2], y3 = y[3], y4 = y[4], y5 = y[5], y6 = y[6], y7 = y[7]
    let y8: Int64 = y[8], y9 = y[9], y10 = y[10], y11 = y[11], y12 = y[12], y13 = y[13], y14 = y[14], y15 = y[15]
    let z0: Int64 = x0 + 0x1FFFFFFE - y0
    let z1: Int64 = x1 + 0x1FFFFFFE - y1
    let z2: Int64 = x2 + 0x1FFFFFFE - y2
    let z3: Int64 = x3 + 0x1FFFFFFE - y3
    let z4: Int64 = x4 + 0x1FFFFFFE - y4
    let z5: Int64 = x5 + 0x1FFFFFFE - y5
    let z6: Int64 = x6 + 0x1FFFFFFE - y6
    let z7: Int64 = x7 + 0x1FFFFFFE - y7
    let z8: Int64 = x8 + 0x1FFFFFFC - y8
    let z9: Int64 = x9 + 0x1FFFFFFE - y9
    let z10: Int64 = x10 + 0x1FFFFFFE - y10
    let z11: Int64 = x11 + 0x1FFFFFFE - y11
    let z12: Int64 = x12 + 0x1FFFFFFE - y12
    let z13: Int64 = x13 + 0x1FFFFFFE - y13
    let z14: Int64 = x14 + 0x1FFFFFFE - y14
    let z15: Int64 = x15 + 0x1FFFFFFE - y15
    z2   += z1 >>> 28
    z1 &= M28
    z6   += z5 >>> 28
    z5 &= M28
    z10  += z9 >>> 28
    z9 &= M28
    z14  += z13 >>> 28
    z13 &= M28
    z3   += z2 >>> 28
    z2 &= M28
    z7   += z6 >>> 28
    z6 &= M28
    z11  += z10 >>> 28
    z10 &= M28
    z15  += z14 >>> 28
    z14 &= M28
    let t: Int64 = z15 >>> 28
    z15 &= M28
    z0   += t
    z8   += t
    z4   += z3 >>> 28
    z3 &= M28
    z8   += z7 >>> 28
    z7 &= M28
    z12  += z11 >>> 28
    z11 &= M28
    z1   += z0 >>> 28
    z0 &= M28
    z5   += z4 >>> 28
    z4 &= M28
    z9   += z8 >>> 28
    z8 &= M28
    z13  += z12 >>> 28
    z12 &= M28
    z[0] = z0
    z[1] = z1
    z[2] = z2
    z[3] = z3
    z[4] = z4
    z[5] = z5
    z[6] = z6
    z[7] = z7
    z[8] = z8
    z[9] = z9
    z[10] = z10
    z[11] = z11
    z[12] = z12
    z[13] = z13
    z[14] = z14
    z[15] = z15
    }

    static public func subOne(z: Array<Int64>) {
    let one: Array<Int64> = create()
    one[0] = 1
    sub(z, one, z)
    }

    static public func zero(z: Array<Int64>) {
    for (i in 0..SIZE) {
        z[i] = 0
    }
    }

}