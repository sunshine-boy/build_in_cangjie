// X25519Field.cj — 自动翻译
// 源: org.bouncycastle.math.ec.rfc7748.X25519Field
// 模块: bouncycastle::math::ec::rfc7748

use bouncycastle::math::raw::Mod

class X25519Field {

    static public func add(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    for (i in 0..SIZE) {
        z[i] = x[i] + y[i]
    }
    }

    static public func addOne(z: Array<Int64>) {
    z[0] += 1
    }

    static public func apm(x: Array<Int64>, y: Array<Int64>, zp: Array<Int64>, zm: Array<Int64>) {
    for (i in 0..SIZE) {
        let xi: Int64 = x[i], yi = y[i]
        zp[i] = xi + yi
        zm[i] = xi - yi
    }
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
    let z0: Int64 = z[0], z1 = z[1], z2 = z[2], z3 = z[3], z4 = z[4]
    let z5: Int64 = z[5], z6 = z[6], z7 = z[7], z8 = z[8], z9 = z[9]
    z2 += (z1 >> 26)
    z1 &= M26
    z4 += (z3 >> 26)
    z3 &= M26
    z7 += (z6 >> 26)
    z6 &= M26
    z9 += (z8 >> 26)
    z8 &= M26
    z3 += (z2 >> 25)
    z2 &= M25
    z5 += (z4 >> 25)
    z4 &= M25
    z8 += (z7 >> 25)
    z7 &= M25
    //        z0 += (z9 >> 24) * 19; z9 &= M24;
    z0 += (z9 >> 25) * 38
    z9 &= M25
    z1 += (z0 >> 26)
    z0 &= M26
    z6 += (z5 >> 26)
    z5 &= M26
    z2 += (z1 >> 26)
    z1 &= M26
    z4 += (z3 >> 26)
    z3 &= M26
    z7 += (z6 >> 26)
    z6 &= M26
    z9 += (z8 >> 26)
    z8 &= M26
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
    //      assert negate >>> 1 == 0;
    let mask: Int64 = 0 - negate
    for (i in 0..SIZE) {
        z[i] = (z[i] ^ mask) - mask
    }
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
    decode255(x, 0, z, 0)
    }

    static public func decode128(is: Array<Int64>, off: Int64, z: Array<Int64>, zOff: Int64) {
    let t0: Int64 = is[off + 0], t1 = is[off + 1], t2 = is[off + 2], t3 = is[off + 3]
    z[zOff + 0] = t0 & M26
    z[zOff + 1] = ((t1 <<  6) | (t0 >>> 26)) & M26
    z[zOff + 2] = ((t2 << 12) | (t1 >>> 20)) & M25
    z[zOff + 3] = ((t3 << 19) | (t2 >>> 13)) & M26
    z[zOff + 4] = t3 >>> 7
    }

    static public func decode255(x: Array<Int8>, z: Array<Int64>) {
    decode255(x, 0, z, 0)
    }

    static public func encode(x: Array<Int64>, z: Array<Int64>, zOff: Int64) {
    encode128(x, 0, z, zOff)
    encode128(x, 5, z, zOff + 4)
    }

    static public func encode128(x: Array<Int64>, xOff: Int64, is: Array<Int64>, off: Int64) {
    let x0: Int64 = x[xOff + 0], x1 = x[xOff + 1], x2 = x[xOff + 2], x3 = x[xOff + 3], x4 = x[xOff + 4]
    is[off + 0] =  x0         | (x1 << 26)
    is[off + 1] = (x1 >>>  6) | (x2 << 20)
    is[off + 2] = (x2 >>> 12) | (x3 << 13)
    is[off + 3] = (x3 >>> 19) | (x4 <<  7)
    }

    static public func encode32(n: Int64, bs: Array<Int8>, off: Int64) {
    bs[  off] = (byte)(n       )
    bs[++off] = (byte)(n >>>  8)
    bs[++off] = (byte)(n >>> 16)
    bs[++off] = (byte)(n >>> 24)
    }

    static public func inv(x: Array<Int64>, z: Array<Int64>) {
    //        int[] x2 = create();
    //        int[] t = create();
    //        powPm5d8(x, x2, t);
    //        sqr(t, 3, t);
    //        mul(t, x2, z);
    let t: Array<Int64> = create()
    let u: Array<Int64> = Array<Int64>(8)
    copy(x, 0, t, 0)
    normalize(t)
    encode(t, u, 0)
    Mod.modOddInverse(P32, u, u)
    decode255(u, z)
    }

    static public func invVar(x: Array<Int64>, z: Array<Int64>) {
    let t: Array<Int64> = create()
    let u: Array<Int64> = Array<Int64>(8)
    copy(x, 0, t, 0)
    normalize(t)
    encode(t, u, 0)
    Mod.modOddInverseVar(P32, u, u)
    decode255(u, z)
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
    let x0: Int64 = x[0], x1 = x[1], x2 = x[2], x3 = x[3], x4 = x[4]
    let x5: Int64 = x[5], x6 = x[6], x7 = x[7], x8 = x[8], x9 = x[9]
    long c0, c1, c2, c3
    c0  = (long)x2 * y
    x2 = (int)c0 & M25
    c0 >>= 25
    c1  = (long)x4 * y
    x4 = (int)c1 & M25
    c1 >>= 25
    c2  = (long)x7 * y
    x7 = (int)c2 & M25
    c2 >>= 25
    //        c3  = (long)x9 * y; x9 = (int)c3 & M24; c3 >>= 24;
    //        c3 *= 19;
    c3  = (long)x9 * y
    x9 = (int)c3 & M25
    c3 >>= 25
    c3 *= 38
    c3 += (long)x0 * y
    z[0] = (int)c3 & M26
    c3 >>= 26
    c1 += (long)x5 * y
    z[5] = (int)c1 & M26
    c1 >>= 26
    c3 += (long)x1 * y
    z[1] = (int)c3 & M26
    c3 >>= 26
    c0 += (long)x3 * y
    z[3] = (int)c0 & M26
    c0 >>= 26
    c1 += (long)x6 * y
    z[6] = (int)c1 & M26
    c1 >>= 26
    c2 += (long)x8 * y
    z[8] = (int)c2 & M26
    c2 >>= 26
    z[2] = x2 + (int)c3
    z[4] = x4 + (int)c0
    z[7] = x7 + (int)c1
    z[9] = x9 + (int)c2
    }

    static public func negate(x: Array<Int64>, z: Array<Int64>) {
    for (i in 0..SIZE) {
        z[i] = -x[i]
    }
    }

    static public func normalize(z: Array<Int64>) {
    let x: Int64 = ((z[9] >>> (24 - 1)) & 1)
    reduce(z, x)
    reduce(z, -x)
    //        assert z[9] >>> 24 == 0;
    }

    static public func one(z: Array<Int64>) {
    z[0] = 1
    for (i in 0..SIZE) {
        z[i] = 0
    }
    }

    static public func powPm5d8(x: Array<Int64>, rx2: Array<Int64>, rz: Array<Int64>) {
    // z = x^((p-5)/8) = x^FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD
    // (250 1s) (1 0s) (1 1s)
    // Addition chain: [1] 2 3 5 10 15 25 50 75 125 [250]
    FFFFFFFD) (1 1s)25 [250]        int[] x2 = rx2;         sqr(x, x2);             mul(x, x2, x2);        int[] x3 = create();    sqr(x2, x3);            mul(x, x3, x3);        int[] x5 = x3;          sqr(x3, 2, x5);         mul(x2, x5, x5);        int[] x10 = create();   sqr(x5, 5, x10);        mul(x5, x10, x10);        int[] x15 = create();   sqr(x10, 5, x15);       mul(x5, x15, x15);        int[] x25 = x5;         sqr(x15, 10, x25);      mul(x10, x25, x25);        int[] x50 = x10;        sqr(x25, 25, x50);      mul(x25, x50, x50);        int[] x75 = x15;        sqr(x50, 25, x75);      mul(x25, x75, x75);        int[] x125 = x25;       sqr(x75, 50, x125);     mul(x50, x125, x125);        int[] x250 = x50;       sqr(x125, 125, x250);   mul(x125, x250, x250);        int[] t = x125;        sqr(x250, 2, t);        mul(t, x, rz)
    }

    static public func reduce(z: Array<Int64>, x: Int64) {
    let t: Int64 = z[9], z9 = t & M24
    t = (t >> 24) + x
    let cc: Int64 = t * 19
    cc += z[0]
    z[0] = (int)cc & M26
    cc >>= 26
    cc += z[1]
    z[1] = (int)cc & M26
    cc >>= 26
    cc += z[2]
    z[2] = (int)cc & M25
    cc >>= 25
    cc += z[3]
    z[3] = (int)cc & M26
    cc >>= 26
    cc += z[4]
    z[4] = (int)cc & M25
    cc >>= 25
    cc += z[5]
    z[5] = (int)cc & M26
    cc >>= 26
    cc += z[6]
    z[6] = (int)cc & M26
    cc >>= 26
    cc += z[7]
    z[7] = (int)cc & M25
    cc >>= 25
    cc += z[8]
    z[8] = (int)cc & M26
    cc >>= 26
    z[9] = z9 + (int)cc
    }

    static public func sqr(x: Array<Int64>, z: Array<Int64>) {
    let x0: Int64 = x[0]
    let x1: Int64 = x[1]
    let x2: Int64 = x[2]
    let x3: Int64 = x[3]
    let x4: Int64 = x[4]
    let u0: Int64 = x[5]
    let u1: Int64 = x[6]
    let u2: Int64 = x[7]
    let u3: Int64 = x[8]
    let u4: Int64 = x[9]
    let x1_2: Int64 = x1 * 2
    let x2_2: Int64 = x2 * 2
    let x3_2: Int64 = x3 * 2
    let x4_2: Int64 = x4 * 2
    let a0: Int64 = x0 * x0.toInt64()
    let a1: Int64 = x0 * x1_2.toInt64()
    let a2: Int64 = x0 * x2_2                 + (long)x1 * x1.toInt64()
    let a3: Int64 = x1_2 * x2_2                 + (long)x0 * x3_2.toInt64()
    let a4: Int64 = x2 * x2_2                 + (long)x0 * x4_2                 + (long)x1 * x3_2.toInt64()
    let a5: Int64 = x1_2 * x4_2                 + (long)x2_2 * x3_2.toInt64()
    let a6: Int64 = x2_2 * x4_2                 + (long)x3 * x3.toInt64()
    let a7: Int64 = x3 * x4_2.toInt64()
    let a8: Int64 = x4 * x4_2.toInt64()
    let u1_2: Int64 = u1 * 2
    let u2_2: Int64 = u2 * 2
    let u3_2: Int64 = u3 * 2
    let u4_2: Int64 = u4 * 2
    let b0: Int64 = u0 * u0.toInt64()
    let b1: Int64 = u0 * u1_2.toInt64()
    let b2: Int64 = u0 * u2_2                 + (long)u1 * u1.toInt64()
    let b3: Int64 = u1_2 * u2_2                 + (long)u0 * u3_2.toInt64()
    let b4: Int64 = u2 * u2_2                 + (long)u0 * u4_2                 + (long)u1 * u3_2.toInt64()
    let b5: Int64 = u1_2 * u4_2                 + (long)u2_2 * u3_2.toInt64()
    let b6: Int64 = u2_2 * u4_2                 + (long)u3 * u3.toInt64()
    let b7: Int64 = u3 * u4_2.toInt64()
    let b8: Int64 = u4 * u4_2.toInt64()
    a0 -= b5 * 38
    a1 -= b6 * 38
    a2 -= b7 * 38
    a3 -= b8 * 38
    a5 -= b0
    a6 -= b1
    a7 -= b2
    a8 -= b3
    //        long a9 = -b4;
    x0 += u0
    x1 += u1
    x2 += u2
    x3 += u3
    x4 += u4
    x1_2 = x1 * 2
    x2_2 = x2 * 2
    x3_2 = x3 * 2
    x4_2 = x4 * 2
    let c0: Int64 = x0 * x0.toInt64()
    let c1: Int64 = x0 * x1_2.toInt64()
    let c2: Int64 = x0 * x2_2                 + (long)x1 * x1.toInt64()
    let c3: Int64 = x1_2 * x2_2                 + (long)x0 * x3_2.toInt64()
    let c4: Int64 = x2 * x2_2                 + (long)x0 * x4_2                 + (long)x1 * x3_2.toInt64()
    let c5: Int64 = x1_2 * x4_2                 + (long)x2_2 * x3_2.toInt64()
    let c6: Int64 = x2_2 * x4_2                 + (long)x3 * x3.toInt64()
    let c7: Int64 = x3 * x4_2.toInt64()
    let c8: Int64 = x4 * x4_2.toInt64()
    int z8, z9
    var t: Int64
    t        = a8 + (c3 - a3)
    z8       = (int)t & M26
    t >>= 26
    //        t       += a9 + (c4 - a4);
    t       +=      (c4 - a4) - b4
    //        z9       = (int)t & M24; t >>= 24;
    //        t        = a0 + (t + ((c5 - a5) << 1)) * 19;
    z9       = (int)t & M25
    t >>= 25
    t        = a0 + (t + c5 - a5) * 38
    z[0]     = (int)t & M26
    t >>= 26
    t       += a1 + (c6 - a6) * 38
    z[1]     = (int)t & M26
    t >>= 26
    t       += a2 + (c7 - a7) * 38
    z[2]     = (int)t & M25
    t >>= 25
    t       += a3 + (c8 - a8) * 38
    z[3]     = (int)t & M26
    t >>= 26
    //        t       += a4 - a9 * 38;
    t       += a4 + b4 * 38
    z[4]     = (int)t & M25
    t >>= 25
    t       += a5 + (c0 - a0)
    z[5]     = (int)t & M26
    t >>= 26
    t       += a6 + (c1 - a1)
    z[6]     = (int)t & M26
    t >>= 26
    t       += a7 + (c2 - a2)
    z[7]     = (int)t & M25
    t >>= 25
    t       += z8
    z[8]     = (int)t & M26
    t >>= 26
    z[9]     = z9 + (int)t
    }

    static public func sqrtRatioVar(u: Array<Int64>, v: Array<Int64>, z: Array<Int64>): Bool {
    let uv3: Array<Int64> = create()
    let uv7: Array<Int64> = create()
    mul(u, v, uv3)
    sqr(v, uv7)
    mul(uv3, uv7, uv3)
    sqr(uv7, uv7)
    mul(uv7, uv3, uv7)
    let t: Array<Int64> = create()
    let x: Array<Int64> = create()
    powPm5d8(uv7, t, x)
    mul(x, uv3, x)
    let vx2: Array<Int64> = create()
    sqr(x, vx2)
    mul(vx2, v, vx2)
    sub(vx2, u, t)
    normalize(t)
    if (isZeroVar(t))        {
            copy(x, 0, z, 0) {
        ;
            return true
    }
    add(vx2, u, t)
    normalize(t)
    if (isZeroVar(t))        {
            mul(x, ROOT_NEG_ONE, z) {
        ;
            return true
    }
    return false
    }

    static public func sub(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    for (i in 0..SIZE) {
        z[i] = x[i] - y[i]
    }
    }

    static public func subOne(z: Array<Int64>) {
    z[0] -= 1
    }

    static public func zero(z: Array<Int64>) {
    for (i in 0..SIZE) {
        z[i] = 0
    }
    }

}