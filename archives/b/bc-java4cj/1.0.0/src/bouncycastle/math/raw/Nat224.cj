// Nat224.cj — 自动翻译
// 源: org.bouncycastle.math.raw.Nat224
// 模块: bouncycastle::math::raw

use bouncycastle::util::Pack
use std::math

class Nat224 {

    static public func add(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>): Int64 {
    let c: Int64 = 0
    c += (x[0] & M) + (y[0] & M)
    z[0] = (int)c
    c >>>= 32
    c += (x[1] & M) + (y[1] & M)
    z[1] = (int)c
    c >>>= 32
    c += (x[2] & M) + (y[2] & M)
    z[2] = (int)c
    c >>>= 32
    c += (x[3] & M) + (y[3] & M)
    z[3] = (int)c
    c >>>= 32
    c += (x[4] & M) + (y[4] & M)
    z[4] = (int)c
    c >>>= 32
    c += (x[5] & M) + (y[5] & M)
    z[5] = (int)c
    c >>>= 32
    c += (x[6] & M) + (y[6] & M)
    z[6] = (int)c
    c >>>= 32
    return c.toInt64()
    }

    static public func addBothTo(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>): Int64 {
    let c: Int64 = 0
    c += (x[0] & M) + (y[0] & M) + (z[0] & M)
    z[0] = (int)c
    c >>>= 32
    c += (x[1] & M) + (y[1] & M) + (z[1] & M)
    z[1] = (int)c
    c >>>= 32
    c += (x[2] & M) + (y[2] & M) + (z[2] & M)
    z[2] = (int)c
    c >>>= 32
    c += (x[3] & M) + (y[3] & M) + (z[3] & M)
    z[3] = (int)c
    c >>>= 32
    c += (x[4] & M) + (y[4] & M) + (z[4] & M)
    z[4] = (int)c
    c >>>= 32
    c += (x[5] & M) + (y[5] & M) + (z[5] & M)
    z[5] = (int)c
    c >>>= 32
    c += (x[6] & M) + (y[6] & M) + (z[6] & M)
    z[6] = (int)c
    c >>>= 32
    return c.toInt64()
    }

    static public func addTo(x: Array<Int64>, z: Array<Int64>): Int64 {
    let c: Int64 = 0
    c += (x[0] & M) + (z[0] & M)
    z[0] = (int)c
    c >>>= 32
    c += (x[1] & M) + (z[1] & M)
    z[1] = (int)c
    c >>>= 32
    c += (x[2] & M) + (z[2] & M)
    z[2] = (int)c
    c >>>= 32
    c += (x[3] & M) + (z[3] & M)
    z[3] = (int)c
    c >>>= 32
    c += (x[4] & M) + (z[4] & M)
    z[4] = (int)c
    c >>>= 32
    c += (x[5] & M) + (z[5] & M)
    z[5] = (int)c
    c >>>= 32
    c += (x[6] & M) + (z[6] & M)
    z[6] = (int)c
    c >>>= 32
    return c.toInt64()
    }

    static public func addToEachOther(u: Array<Int64>, uOff: Int64, v: Array<Int64>, vOff: Int64): Int64 {
    let c: Int64 = 0
    c += (u[uOff + 0] & M) + (v[vOff + 0] & M)
    u[uOff + 0] = (int)c
    v[vOff + 0] = (int)c
    c >>>= 32
    c += (u[uOff + 1] & M) + (v[vOff + 1] & M)
    u[uOff + 1] = (int)c
    v[vOff + 1] = (int)c
    c >>>= 32
    c += (u[uOff + 2] & M) + (v[vOff + 2] & M)
    u[uOff + 2] = (int)c
    v[vOff + 2] = (int)c
    c >>>= 32
    c += (u[uOff + 3] & M) + (v[vOff + 3] & M)
    u[uOff + 3] = (int)c
    v[vOff + 3] = (int)c
    c >>>= 32
    c += (u[uOff + 4] & M) + (v[vOff + 4] & M)
    u[uOff + 4] = (int)c
    v[vOff + 4] = (int)c
    c >>>= 32
    c += (u[uOff + 5] & M) + (v[vOff + 5] & M)
    u[uOff + 5] = (int)c
    v[vOff + 5] = (int)c
    c >>>= 32
    c += (u[uOff + 6] & M) + (v[vOff + 6] & M)
    u[uOff + 6] = (int)c
    v[vOff + 6] = (int)c
    c >>>= 32
    return c.toInt64()
    }

    static public func copy(x: Array<Int64>, z: Array<Int64>) {
    z[0] = x[0]
    z[1] = x[1]
    z[2] = x[2]
    z[3] = x[3]
    z[4] = x[4]
    z[5] = x[5]
    z[6] = x[6]
    }

    static public func create(): Array<Int64> {
    return Array<Int64>(7)
    }

    static public func createExt(): Array<Int64> {
    return Array<Int64>(14)
    }

    static public func diff(x: Array<Int64>, xOff: Int64, y: Array<Int64>, yOff: Int64, z: Array<Int64>, zOff: Int64): Bool {
    let pos: Bool = gte(x, xOff, y, yOff)
    if (pos)        {
            sub(x, xOff, y, yOff, z, zOff) {
    }
    else        {
            sub(y, yOff, x, xOff, z, zOff);
        }
    return pos
    }

    static public func eq(x: Array<Int64>, y: Array<Int64>): Bool {
    var i = 6
    while (i >= 0) {
        if (x[i] != y[i]) {
            return false
        }
        --i
    }
    return true
    }

    static public func fromBigInteger(x: BigInt): Array<Int64> {
    if (x.sign() < 0 || x.bitLength() > 224)        {
            throw new IllegalArgumentException() {
    }
    let z: Array<Int64> = create()
    // NOTE: Use a fixed number of loop iterations
    terations        for (int i = 0; i < 7; ++i)        {
            z[i] = x.intValue();
            x = x.shiftRight(32);
        }
    return z
    }

    static public func getBit(x: Array<Int64>, bit: Int64): Int64 {
    if (bit == 0) {
        return x[0] & 1
    }
    let w: Int64 = bit >> 5
    if (w < 0 || w >= 7) {
        return 0
    }
    let b: Int64 = bit & 31
    return (x[w] >>> b) & 1
    }

    static public func gte(x: Array<Int64>, y: Array<Int64>): Bool {
    var i = 6
    while (i >= 0) {
        let x_i: Int64 = x[i] + Integer.MIN_VALUE
        let y_i: Int64 = y[i] + Integer.MIN_VALUE
        if (x_i < y_i) {
            return false
        }
        if (x_i > y_i) {
            return true
        }
        --i
    }
    return true
    }

    static public func isOne(x: Array<Int64>): Bool {
    if (x[0] != 1) {
        return false
    }
    for (i in 0..7) {
        if (x[i] != 0) {
            return false
        }
    }
    return true
    }

    static public func isZero(x: Array<Int64>): Bool {
    for (i in 0..7) {
        if (x[i] != 0) {
            return false
        }
    }
    return true
    }

    static public func mul(x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>) {
    let y_0: Int64 = y[0] & M
    let y_1: Int64 = y[1] & M
    let y_2: Int64 = y[2] & M
    let y_3: Int64 = y[3] & M
    let y_4: Int64 = y[4] & M
    let y_5: Int64 = y[5] & M
    let y_6: Int64 = y[6] & M
    {
            long c = 0, x_0 = x[0] & M;
            c += x_0 * y_0;
            zz[0] = (int)c;
            c >>>= 32;
            c += x_0 * y_1;
            zz[1] = (int)c;
            c >>>= 32;
            c += x_0 * y_2;
            zz[2] = (int)c;
            c >>>= 32;
            c += x_0 * y_3;
            zz[3] = (int)c;
            c >>>= 32;
            c += x_0 * y_4;
            zz[4] = (int)c;
            c >>>= 32;
            c += x_0 * y_5;
            zz[5] = (int)c;
            c >>>= 32;
            c += x_0 * y_6;
            zz[6] = (int)c;
            c >>>= 32;
            zz[7] = (int)c;
        }
    for (i in 0..7) {
        let c: Int64 = 0, x_i = x[i] & M
        c += x_i * y_0 + (zz[i + 0] & M)
        zz[i + 0] = (int)c
        c >>>= 32
        c += x_i * y_1 + (zz[i + 1] & M)
        zz[i + 1] = (int)c
        c >>>= 32
        c += x_i * y_2 + (zz[i + 2] & M)
        zz[i + 2] = (int)c
        c >>>= 32
        c += x_i * y_3 + (zz[i + 3] & M)
        zz[i + 3] = (int)c
        c >>>= 32
        c += x_i * y_4 + (zz[i + 4] & M)
        zz[i + 4] = (int)c
        c >>>= 32
        c += x_i * y_5 + (zz[i + 5] & M)
        zz[i + 5] = (int)c
        c >>>= 32
        c += x_i * y_6 + (zz[i + 6] & M)
        zz[i + 6] = (int)c
        c >>>= 32
        zz[i + 7] = (int)c
    }
    }

    static public func mulAddTo(x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>): Int64 {
    let y_0: Int64 = y[0] & M
    let y_1: Int64 = y[1] & M
    let y_2: Int64 = y[2] & M
    let y_3: Int64 = y[3] & M
    let y_4: Int64 = y[4] & M
    let y_5: Int64 = y[5] & M
    let y_6: Int64 = y[6] & M
    let zc: Int64 = 0
    for (i in 0..7) {
        let c: Int64 = 0, x_i = x[i] & M
        c += x_i * y_0 + (zz[i + 0] & M)
        zz[i + 0] = (int)c
        c >>>= 32
        c += x_i * y_1 + (zz[i + 1] & M)
        zz[i + 1] = (int)c
        c >>>= 32
        c += x_i * y_2 + (zz[i + 2] & M)
        zz[i + 2] = (int)c
        c >>>= 32
        c += x_i * y_3 + (zz[i + 3] & M)
        zz[i + 3] = (int)c
        c >>>= 32
        c += x_i * y_4 + (zz[i + 4] & M)
        zz[i + 4] = (int)c
        c >>>= 32
        c += x_i * y_5 + (zz[i + 5] & M)
        zz[i + 5] = (int)c
        c >>>= 32
        c += x_i * y_6 + (zz[i + 6] & M)
        zz[i + 6] = (int)c
        c >>>= 32
        zc += c + (zz[i + 7] & M)
        zz[i + 7] = (int)zc
        zc >>>= 32
    }
    return zc.toInt64()
    }

    static public func mul33Add(w: Int64, x: Array<Int64>, xOff: Int64, y: Array<Int64>, yOff: Int64, z: Array<Int64>, zOff: Int64): Int64 {
    // assert w >>> 31 == 0;
    31 == 0
    let c: Int64 = 0, wVal = w & M
    let x0: Int64 = x[xOff + 0] & M
    c += wVal * x0 + (y[yOff + 0] & M)
    z[zOff + 0] = (int)c
    c >>>= 32
    let x1: Int64 = x[xOff + 1] & M
    c += wVal * x1 + x0 + (y[yOff + 1] & M)
    z[zOff + 1] = (int)c
    c >>>= 32
    let x2: Int64 = x[xOff + 2] & M
    c += wVal * x2 + x1 + (y[yOff + 2] & M)
    z[zOff + 2] = (int)c
    c >>>= 32
    let x3: Int64 = x[xOff + 3] & M
    c += wVal * x3 + x2 + (y[yOff + 3] & M)
    z[zOff + 3] = (int)c
    c >>>= 32
    let x4: Int64 = x[xOff + 4] & M
    c += wVal * x4 + x3 + (y[yOff + 4] & M)
    z[zOff + 4] = (int)c
    c >>>= 32
    let x5: Int64 = x[xOff + 5] & M
    c += wVal * x5 + x4 + (y[yOff + 5] & M)
    z[zOff + 5] = (int)c
    c >>>= 32
    let x6: Int64 = x[xOff + 6] & M
    c += wVal * x6 + x5 + (y[yOff + 6] & M)
    z[zOff + 6] = (int)c
    c >>>= 32
    c += x6
    return c
    }

    static public func mulByWord(x: Int64, z: Array<Int64>): Int64 {
    let c: Int64 = 0, xVal = x & M
    c += xVal * (z[0] & M)
    z[0] = (int)c
    c >>>= 32
    c += xVal * (z[1] & M)
    z[1] = (int)c
    c >>>= 32
    c += xVal * (z[2] & M)
    z[2] = (int)c
    c >>>= 32
    c += xVal * (z[3] & M)
    z[3] = (int)c
    c >>>= 32
    c += xVal * (z[4] & M)
    z[4] = (int)c
    c >>>= 32
    c += xVal * (z[5] & M)
    z[5] = (int)c
    c >>>= 32
    c += xVal * (z[6] & M)
    z[6] = (int)c
    c >>>= 32
    return c.toInt64()
    }

    static public func mulByWordAddTo(x: Int64, y: Array<Int64>, z: Array<Int64>): Int64 {
    let c: Int64 = 0, xVal = x & M
    c += xVal * (z[0] & M) + (y[0] & M)
    z[0] = (int)c
    c >>>= 32
    c += xVal * (z[1] & M) + (y[1] & M)
    z[1] = (int)c
    c >>>= 32
    c += xVal * (z[2] & M) + (y[2] & M)
    z[2] = (int)c
    c >>>= 32
    c += xVal * (z[3] & M) + (y[3] & M)
    z[3] = (int)c
    c >>>= 32
    c += xVal * (z[4] & M) + (y[4] & M)
    z[4] = (int)c
    c >>>= 32
    c += xVal * (z[5] & M) + (y[5] & M)
    z[5] = (int)c
    c >>>= 32
    c += xVal * (z[6] & M) + (y[6] & M)
    z[6] = (int)c
    c >>>= 32
    return c.toInt64()
    }

    static public func mulWordAddTo(x: Int64, y: Array<Int64>, yOff: Int64, z: Array<Int64>, zOff: Int64): Int64 {
    let c: Int64 = 0, xVal = x & M
    c += xVal * (y[yOff + 0] & M) + (z[zOff + 0] & M)
    z[zOff + 0] = (int)c
    c >>>= 32
    c += xVal * (y[yOff + 1] & M) + (z[zOff + 1] & M)
    z[zOff + 1] = (int)c
    c >>>= 32
    c += xVal * (y[yOff + 2] & M) + (z[zOff + 2] & M)
    z[zOff + 2] = (int)c
    c >>>= 32
    c += xVal * (y[yOff + 3] & M) + (z[zOff + 3] & M)
    z[zOff + 3] = (int)c
    c >>>= 32
    c += xVal * (y[yOff + 4] & M) + (z[zOff + 4] & M)
    z[zOff + 4] = (int)c
    c >>>= 32
    c += xVal * (y[yOff + 5] & M) + (z[zOff + 5] & M)
    z[zOff + 5] = (int)c
    c >>>= 32
    c += xVal * (y[yOff + 6] & M) + (z[zOff + 6] & M)
    z[zOff + 6] = (int)c
    c >>>= 32
    return c.toInt64()
    }

    static public func mul33DWordAdd(x: Int64, y: Int64, z: Array<Int64>, zOff: Int64): Int64 {
    // assert x >>> 31 == 0;
    31 == 0
    // assert zOff <= 3;
    ff <= 3
    let c: Int64 = 0, xVal = x & M
    let y00: Int64 = y & M
    c += xVal * y00 + (z[zOff + 0] & M)
    z[zOff + 0] = (int)c
    c >>>= 32
    let y01: Int64 = y >>> 32
    c += xVal * y01 + y00 + (z[zOff + 1] & M)
    z[zOff + 1] = (int)c
    c >>>= 32
    c += y01 + (z[zOff + 2] & M)
    z[zOff + 2] = (int)c
    c >>>= 32
    c += (z[zOff + 3] & M)
    z[zOff + 3] = (int)c
    c >>>= 32
    return (if(c == 0) { 0 } else { Nat.incAt(7, z, zOff, 4) })
    }

    static public func mul33WordAdd(x: Int64, y: Int64, z: Array<Int64>, zOff: Int64): Int64 {
    // assert x >>> 31 == 0;
    31 == 0
    // assert zOff <= 4;
    ff <= 4
    let c: Int64 = 0, xVal = x & M, yVal = y & M
    c += yVal * xVal + (z[zOff + 0] & M)
    z[zOff + 0] = (int)c
    c >>>= 32
    c += yVal + (z[zOff + 1] & M)
    z[zOff + 1] = (int)c
    c >>>= 32
    c += (z[zOff + 2] & M)
    z[zOff + 2] = (int)c
    c >>>= 32
    return (if(c == 0) { 0 } else { Nat.incAt(7, z, zOff, 3) })
    }

    static public func mulWordDwordAdd(x: Int64, y: Int64, z: Array<Int64>, zOff: Int64): Int64 {
    // assert zOff <= 4;
    ff <= 4
    let c: Int64 = 0, xVal = x & M
    c += xVal * (y & M) + (z[zOff + 0] & M)
    z[zOff + 0] = (int)c
    c >>>= 32
    c += xVal * (y >>> 32) + (z[zOff + 1] & M)
    z[zOff + 1] = (int)c
    c >>>= 32
    c += (z[zOff + 2] & M)
    z[zOff + 2] = (int)c
    c >>>= 32
    return (if(c == 0) { 0 } else { Nat.incAt(7, z, zOff, 3) })
    }

    static public func mulWord(x: Int64, y: Array<Int64>, z: Array<Int64>, zOff: Int64): Int64 {
    let c: Int64 = 0, xVal = x & M
    let i: Int64 = 0
    while (true) {
        c += xVal * (y[i] & M)
        z[zOff + i] = (int)c
        c >>>= 32
        if (!(++i < 7)) {
            break
        }
    }
    return c.toInt64()
    }

    static public func square(x: Array<Int64>, zz: Array<Int64>) {
    let x_0: Int64 = x[0] & M
    var zz_1: Int64
    let c: Int64 = 0, w
    {
            int i = 6, j = 14;
            do
            {
                long xVal = (x[i--] & M);
                long p = xVal * xVal;
                zz[--j] = (c << 31) | (int)(p >>> 33);
                zz[--j] = (int)(p >>> 1);
                c = (int)p;
            }
            while (i > 0);

            {
                long p = x_0 * x_0;
                zz_1 = ((c << 31) & M) | (p >>> 33);
                zz[0] = (int)p;
                c = (int)(p >>> 32) & 1;
            }
        }
    let x_1: Int64 = x[1] & M
    let zz_2: Int64 = zz[2] & M
    {
            zz_1 += x_1 * x_0;
            w = (int)zz_1;
            zz[1] = (w << 1) | c;
            c = w >>> 31;
            zz_2 += zz_1 >>> 32;
        }
    let x_2: Int64 = x[2] & M
    let zz_3: Int64 = zz[3] & M
    let zz_4: Int64 = zz[4] & M
    {
            zz_2 += x_2 * x_0;
            w = (int)zz_2;
            zz[2] = (w << 1) | c;
            c = w >>> 31;
            zz_3 += (zz_2 >>> 32) + x_2 * x_1;
            zz_4 += zz_3 >>> 32;
            zz_3 &= M;
        }
    let x_3: Int64 = x[3] & M
    let zz_5: Int64 = (zz[5] & M) + (zz_4 >>> 32)
    zz_4 &= M
    let zz_6: Int64 = (zz[6] & M) + (zz_5 >>> 32)
    zz_5 &= M
    {
            zz_3 += x_3 * x_0;
            w = (int)zz_3;
            zz[3] = (w << 1) | c;
            c = w >>> 31;
            zz_4 += (zz_3 >>> 32) + x_3 * x_1;
            zz_5 += (zz_4 >>> 32) + x_3 * x_2;
            zz_4 &= M;
            zz_6 += zz_5 >>> 32;
            zz_5 &= M;
        }
    let x_4: Int64 = x[4] & M
    let zz_7: Int64 = (zz[7] & M) + (zz_6 >>> 32)
    zz_6 &= M
    let zz_8: Int64 = (zz[8] & M) + (zz_7 >>> 32)
    zz_7 &= M
    {
            zz_4 += x_4 * x_0;
            w = (int)zz_4;
            zz[4] = (w << 1) | c;
            c = w >>> 31;
            zz_5 += (zz_4 >>> 32) + x_4 * x_1;
            zz_6 += (zz_5 >>> 32) + x_4 * x_2;
            zz_5 &= M;
            zz_7 += (zz_6 >>> 32) + x_4 * x_3;
            zz_6 &= M;
            zz_8 += zz_7 >>> 32;
            zz_7 &= M;
        }
    let x_5: Int64 = x[5] & M
    let zz_9: Int64 = (zz[9] & M) + (zz_8 >>> 32)
    zz_8 &= M
    let zz_10: Int64 = (zz[10] & M) + (zz_9 >>> 32)
    zz_9 &= M
    {
            zz_5 += x_5 * x_0;
            w = (int)zz_5;
            zz[5] = (w << 1) | c;
            c = w >>> 31;
            zz_6 += (zz_5 >>> 32) + x_5 * x_1;
            zz_7 += (zz_6 >>> 32) + x_5 * x_2;
            zz_6 &= M;
            zz_8 += (zz_7 >>> 32) + x_5 * x_3;
            zz_7 &= M;
            zz_9 += (zz_8 >>> 32) + x_5 * x_4;
            zz_8 &= M;
            zz_10 += zz_9 >>> 32;
            zz_9 &= M;
        }
    let x_6: Int64 = x[6] & M
    let zz_11: Int64 = (zz[11] & M) + (zz_10 >>> 32)
    zz_10 &= M
    let zz_12: Int64 = (zz[12] & M) + (zz_11 >>> 32)
    zz_11 &= M
    {
            zz_6 += x_6 * x_0;
            w = (int)zz_6;
            zz[6] = (w << 1) | c;
            c = w >>> 31;
            zz_7 += (zz_6 >>> 32) + x_6 * x_1;
            zz_8 += (zz_7 >>> 32) + x_6 * x_2;
            zz_9 += (zz_8 >>> 32) + x_6 * x_3;
            zz_10 += (zz_9 >>> 32) + x_6 * x_4;
            zz_11 += (zz_10 >>> 32) + x_6 * x_5;
            zz_12 += zz_11 >>> 32;
        }
    w = (int)zz_7
    zz[7] = (w << 1) | c
    c = w >>> 31
    w = (int)zz_8
    zz[8] = (w << 1) | c
    c = w >>> 31
    w = (int)zz_9
    zz[9] = (w << 1) | c
    c = w >>> 31
    w = (int)zz_10
    zz[10] = (w << 1) | c
    c = w >>> 31
    w = (int)zz_11
    zz[11] = (w << 1) | c
    c = w >>> 31
    w = (int)zz_12
    zz[12] = (w << 1) | c
    c = w >>> 31
    w = zz[13] + (int)(zz_12 >>> 32)
    zz[13] = (w << 1) | c
    }

    static public func sub(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>): Int64 {
    let c: Int64 = 0
    c += (x[0] & M) - (y[0] & M)
    z[0] = (int)c
    c >>= 32
    c += (x[1] & M) - (y[1] & M)
    z[1] = (int)c
    c >>= 32
    c += (x[2] & M) - (y[2] & M)
    z[2] = (int)c
    c >>= 32
    c += (x[3] & M) - (y[3] & M)
    z[3] = (int)c
    c >>= 32
    c += (x[4] & M) - (y[4] & M)
    z[4] = (int)c
    c >>= 32
    c += (x[5] & M) - (y[5] & M)
    z[5] = (int)c
    c >>= 32
    c += (x[6] & M) - (y[6] & M)
    z[6] = (int)c
    c >>= 32
    return c.toInt64()
    }

    static public func subBothFrom(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>): Int64 {
    let c: Int64 = 0
    c += (z[0] & M) - (x[0] & M) - (y[0] & M)
    z[0] = (int)c
    c >>= 32
    c += (z[1] & M) - (x[1] & M) - (y[1] & M)
    z[1] = (int)c
    c >>= 32
    c += (z[2] & M) - (x[2] & M) - (y[2] & M)
    z[2] = (int)c
    c >>= 32
    c += (z[3] & M) - (x[3] & M) - (y[3] & M)
    z[3] = (int)c
    c >>= 32
    c += (z[4] & M) - (x[4] & M) - (y[4] & M)
    z[4] = (int)c
    c >>= 32
    c += (z[5] & M) - (x[5] & M) - (y[5] & M)
    z[5] = (int)c
    c >>= 32
    c += (z[6] & M) - (x[6] & M) - (y[6] & M)
    z[6] = (int)c
    c >>= 32
    return c.toInt64()
    }

    static public func subFrom(x: Array<Int64>, z: Array<Int64>): Int64 {
    let c: Int64 = 0
    c += (z[0] & M) - (x[0] & M)
    z[0] = (int)c
    c >>= 32
    c += (z[1] & M) - (x[1] & M)
    z[1] = (int)c
    c >>= 32
    c += (z[2] & M) - (x[2] & M)
    z[2] = (int)c
    c >>= 32
    c += (z[3] & M) - (x[3] & M)
    z[3] = (int)c
    c >>= 32
    c += (z[4] & M) - (x[4] & M)
    z[4] = (int)c
    c >>= 32
    c += (z[5] & M) - (x[5] & M)
    z[5] = (int)c
    c >>= 32
    c += (z[6] & M) - (x[6] & M)
    z[6] = (int)c
    c >>= 32
    return c.toInt64()
    }

    static public func toBigInteger(x: Array<Int64>): BigInt {
    let bs: Array<Int8> = Array<Int8>(28)
    for (i in 0..7) {
        let x_i: Int64 = x[i]
        if (x_i != 0)            {
                Pack.intToBigEndian(x_i, bs, (6 - i) << 2) {
        }
    }
    return BigInt(1, bs)
    }

    static public func zero(z: Array<Int64>) {
    z[0] = 0
    z[1] = 0
    z[2] = 0
    z[3] = 0
    z[4] = 0
    z[5] = 0
    z[6] = 0
    }

}