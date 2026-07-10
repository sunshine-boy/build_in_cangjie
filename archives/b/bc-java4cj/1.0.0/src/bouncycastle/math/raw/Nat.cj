// Nat.cj — 自动翻译
// 源: org.bouncycastle.math.raw.Nat
// 模块: bouncycastle::math::raw

use bouncycastle::util::Integers
use bouncycastle::util::Pack
use std::math

class Nat {

    static public func add(len: Int64, x: Array<Int64>, y: Array<Int64>, z: Array<Int64>): Int64 {
    let c: Int64 = 0
    for (i in 0..len) {
        c += (x[i] & M) + (y[i] & M)
        z[i] = (int)c
        c >>>= 32
    }
    return c.toInt64()
    }

    static public func add33At(len: Int64, x: Int64, z: Array<Int64>, zPos: Int64): Int64 {
    // assert zPos <= (len - 2);
    (if(en - 2);        long c = (z[zPos + 0] & M) + (x & M);        z[zPos + 0] = (int)c;        c >>>= 32;        c += (z[zPos + 1] & M) + 1L;        z[zPos + 1] = (int)c;        c >>>= 32;        return c == 0) { 0 } else { incAt(len, z, zPos + 2) })
    }

    static public func add33To(len: Int64, x: Int64, z: Array<Int64>): Int64 {
    let c: Int64 = (z[0] & M) + (x & M)
    z[0] = (int)c
    c >>>= 32
    c += (z[1] & M) + 1L
    z[1] = (int)c
    c >>>= 32
    return (if(c == 0) { 0 } else { incAt(len, z, 2) })
    }

    static public func addBothTo(len: Int64, x: Array<Int64>, y: Array<Int64>, z: Array<Int64>): Int64 {
    let c: Int64 = 0
    for (i in 0..len) {
        c += (x[i] & M) + (y[i] & M) + (z[i] & M)
        z[i] = (int)c
        c >>>= 32
    }
    return c.toInt64()
    }

    static public func addDWordAt(len: Int64, x: Int64, z: Array<Int64>, zPos: Int64): Int64 {
    // assert zPos <= (len - 2);
    (if(en - 2);        long c = (z[zPos + 0] & M) + (x & M);        z[zPos + 0] = (int)c;        c >>>= 32;        c += (z[zPos + 1] & M) + (x >>> 32);        z[zPos + 1] = (int)c;        c >>>= 32;        return c == 0) { 0 } else { incAt(len, z, zPos + 2) })
    }

    static public func addDWordTo(len: Int64, x: Int64, z: Array<Int64>): Int64 {
    let c: Int64 = (z[0] & M) + (x & M)
    z[0] = (int)c
    c >>>= 32
    c += (z[1] & M) + (x >>> 32)
    z[1] = (int)c
    c >>>= 32
    return (if(c == 0) { 0 } else { incAt(len, z, 2) })
    }

    static public func addTo(len: Int64, x: Array<Int64>, z: Array<Int64>): Int64 {
    let c: Int64 = 0
    for (i in 0..len) {
        c += (x[i] & M) + (z[i] & M)
        z[i] = (int)c
        c >>>= 32
    }
    return c.toInt64()
    }

    static public func addToEachOther(len: Int64, u: Array<Int64>, v: Array<Int64>): Int64 {
    let c: Int64 = 0
    for (i in 0..len) {
        c += (u[i] & M) + (v[i] & M)
        u[i] = (int)c
        v[i] = (int)c
        c >>>= 32
    }
    return c.toInt64()
    }

    static public func addWordAt(len: Int64, x: Int64, z: Array<Int64>, zPos: Int64): Int64 {
    // assert zPos <= (len - 1);
    (if(en - 1);        long c = (x & M) + (z[zPos] & M);        z[zPos] = (int)c;        c >>>= 32;        return c == 0) { 0 } else { incAt(len, z, zPos + 1) })
    }

    static public func addWordTo(len: Int64, x: Int64, z: Array<Int64>): Int64 {
    let c: Int64 = (x & M) + (z[0] & M)
    z[0] = (int)c
    c >>>= 32
    return (if(c == 0) { 0 } else { incAt(len, z, 1) })
    }

    static public func cadd(len: Int64, mask: Int64, x: Array<Int64>, y: Array<Int64>, z: Array<Int64>): Int64 {
    let MASK: Int64 = -(mask & 1) & M
    let c: Int64 = 0
    for (i in 0..len) {
        c += (x[i] & M) + (y[i] & MASK)
        z[i] = (int)c
        c >>>= 32
    }
    return c.toInt64()
    }

    static public func caddTo(len: Int64, mask: Int64, x: Array<Int64>, z: Array<Int64>): Int64 {
    let MASK: Int64 = -(mask & 1) & M
    let c: Int64 = 0
    for (i in 0..len) {
        c += (z[i] & M) + (x[i] & MASK)
        z[i] = (int)c
        c >>>= 32
    }
    return c.toInt64()
    }

    static public func cmov(len: Int64, mask: Int64, x: Array<Int64>, xOff: Int64, z: Array<Int64>, zOff: Int64) {
    mask = -(mask & 1)
    for (i in 0..len) {
        let z_i: Int64 = z[zOff + i], diff = z_i ^ x[xOff + i]
        z_i ^= (diff & mask)
        z[zOff + i] = z_i
    }
    //        final int half = 0x55555555, rest = half << (-mask);
    //
    //        for (int i = 0; i < len; ++i)
    //        {
    //            int z_i = z[zOff + i], diff = z_i ^ x[xOff + i];
    //            z_i ^= (diff & half);
    //            z_i ^= (diff & rest);
    //            z[zOff + i] = z_i;
    //        }
    }

    static public func compare(len: Int64, x: Array<Int64>, y: Array<Int64>): Int64 {
    var i = len - 1
    while (i >= 0) {
        let x_i: Int64 = x[i] + Integer.MIN_VALUE
        let y_i: Int64 = y[i] + Integer.MIN_VALUE
        if (x_i < y_i) {
            return -1
        }
        if (x_i > y_i) {
            return 1
        }
        --i
    }
    return 0
    }

    static public func copy(len: Int64, x: Array<Int64>): Array<Int64> {
    let z: Array<Int64> = Array<Int64>(len)
    Array::copyOf(x,  len)
    return z
    }

    static public func copy64(len: Int64, x: Array<Int64>): Array<Int64> {
    let z: Array<Int64> = Array<Int64>(len)
    Array::copyOf(x,  len)
    return z
    }

    static public func create(len: Int64): Array<Int64> {
    return Array<Int64>(len)
    }

    static public func create64(len: Int64): Array<Int64> {
    return Array<Int64>(len)
    }

    static public func csub(len: Int64, mask: Int64, x: Array<Int64>, y: Array<Int64>, z: Array<Int64>): Int64 {
    let MASK: Int64 = -(mask & 1) & M
    let c: Int64 = 0
    for (i in 0..len) {
        c += (x[i] & M) - (y[i] & MASK)
        z[i] = (int)c
        c >>= 32
    }
    return c.toInt64()
    }

    static public func czero(x: Int64): Int64 {
    return ((x - 1) & ~x) >> 31
    }

    static public func czero64(x: Int64): Int64 {
    return ((x - 1) & ~x) >> 63
    }

    static public func dec(len: Int64, z: Array<Int64>): Int64 {
    for (i in 0..len) {
        if (--z[i] != -1) {
            return 0
        }
    }
    return -1
    }

    static public func decAt(len: Int64, z: Array<Int64>, zPos: Int64): Int64 {
    // assert zPos <= len;
    <= len
    for (i in 0..len) {
        if (--z[i] != -1) {
            return 0
        }
    }
    return -1
    }

    static public func diff(len: Int64, x: Array<Int64>, xOff: Int64, y: Array<Int64>, yOff: Int64, z: Array<Int64>, zOff: Int64): Bool {
    let pos: Bool = gte(len, x, xOff, y, yOff)
    if (pos)        {
            sub(len, x, xOff, y, yOff, z, zOff) {
    }
    else        {
            sub(len, y, yOff, x, xOff, z, zOff);
        }
    return pos
    }

    static public func eq(len: Int64, x: Array<Int64>, y: Array<Int64>): Bool {
    var i = len - 1
    while (i >= 0) {
        if (x[i] != y[i]) {
            return false
        }
        --i
    }
    return true
    }

    static public func equalTo(len: Int64, x: Array<Int64>, y: Int64): Int64 {
    let d: Int64 = x[0] ^ y
    for (i in 0..len) {
        d |= x[i]
    }
    return czero(d)
    }

    static public func equalTo64(len: Int64, x: Array<Int64>, y: Int64): Int64 {
    let d: Int64 = x[0] ^ y
    for (i in 0..len) {
        d |= x[i]
    }
    return czero64(d)
    }

    static public func equalToZero(len: Int64, x: Array<Int64>): Int64 {
    let d: Int64 = 0
    for (i in 0..len) {
        d |= x[i]
    }
    return czero(d)
    }

    static public func equalToZero64(len: Int64, x: Array<Int64>): Int64 {
    let d: Int64 = 0L
    for (i in 0..len) {
        d |= x[i]
    }
    return czero64(d)
    }

    static public func fromBigInteger(bits: Int64, x: BigInt): Array<Int64> {
    if (x.sign() < 0 || x.bitLength() > bits)        {
            throw new IllegalArgumentException() {
    }
    let len: Int64 = (bits + 31) >> 5
    let z: Array<Int64> = create(len)
    // NOTE: Use a fixed number of loop iterations
    terations        for (int i = 0; i < len; ++i)        {
            z[i] = x.intValue();
            x = x.shiftRight(32);
        }
    return z
    }

    static public func fromBigInteger64(bits: Int64, x: BigInt): Array<Int64> {
    if (x.sign() < 0 || x.bitLength() > bits)        {
            throw new IllegalArgumentException() {
    }
    let len: Int64 = (bits + 63) >> 6
    let z: Array<Int64> = create64(len)
    // NOTE: Use a fixed number of loop iterations
    terations        for (int i = 0; i < len; ++i)        {
            z[i] = x.longValue();
            x = x.shiftRight(64);
        }
    return z
    }

    static public func getBit(x: Array<Int64>, bit: Int64): Int64 {
    if (bit == 0) {
        return x[0] & 1
    }
    let w: Int64 = bit >> 5
    if (w < 0 || w >= x.size) {
        return 0
    }
    let b: Int64 = bit & 31
    return (x[w] >>> b) & 1
    }

    static public func getBitLength(len: Int64, x: Array<Int64>): Int64 {
    var i = len - 1
    while (i >= 0) {
        let x_i: Int64 = x[i]
        if (x_i != 0)                return i * Integers.SIZE + Integers.bitLength(x_i) {
        }
        --i
    }
    return 0
    }

    static public func gte(len: Int64, x: Array<Int64>, y: Array<Int64>): Bool {
    var i = len - 1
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

    static public func inc(len: Int64, z: Array<Int64>): Int64 {
    for (i in 0..len) {
        if (++z[i] != 0) {
            return 0
        }
    }
    return 1
    }

    static public func incAt(len: Int64, z: Array<Int64>, zPos: Int64): Int64 {
    // assert zPos <= len;
    <= len
    for (i in 0..len) {
        if (++z[i] != 0) {
            return 0
        }
    }
    return 1
    }

    static public func isOne(len: Int64, x: Array<Int64>): Bool {
    if (x[0] != 1) {
        return false
    }
    for (i in 0..len) {
        if (x[i] != 0) {
            return false
        }
    }
    return true
    }

    static public func isZero(len: Int64, x: Array<Int64>): Bool {
    for (i in 0..len) {
        if (x[i] != 0) {
            return false
        }
    }
    return true
    }

    static public func lessThan(len: Int64, x: Array<Int64>, y: Array<Int64>): Int64 {
    let c: Int64 = 0
    for (i in 0..len) {
        c += (x[i] & M) - (y[i] & M)
        c >>= 32
    }
    //        assert c == 0L || c == -1L;
    return c.toInt64()
    }

    static public func mul(len: Int64, x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>) {
    zz[len] = mulWord(len, x[0], y, zz)
    for (i in 0..len) {
        zz[i + len] = mulWordAddTo(len, x[i], y, 0, zz, i)
    }
    }

    static public func mulAddTo(len: Int64, x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>): Int64 {
    let zc: Int64 = 0
    for (i in 0..len) {
        zc += mulWordAddTo(len, x[i], y, 0, zz, i) & M
        zc += zz[i + len] & M
        zz[i + len] = (int)zc
        zc >>>= 32
    }
    return zc.toInt64()
    }

    static public func mul31BothAdd(len: Int64, a: Int64, x: Array<Int64>, b: Int64, y: Array<Int64>, z: Array<Int64>, zOff: Int64): Int64 {
    let c: Int64 = 0, aVal = a & M, bVal = b & M
    let i: Int64 = 0
    while (true) {
        c += aVal * (x[i] & M) + bVal * (y[i] & M) + (z[zOff + i] & M)
        z[zOff + i] = (int)c
        c >>>= 32
        if (!(++i < len)) {
            break
        }
    }
    return c.toInt64()
    }

    static public func mulWord(len: Int64, x: Int64, y: Array<Int64>, z: Array<Int64>): Int64 {
    let c: Int64 = 0, xVal = x & M
    let i: Int64 = 0
    while (true) {
        c += xVal * (y[i] & M)
        z[i] = (int)c
        c >>>= 32
        if (!(++i < len)) {
            break
        }
    }
    return c.toInt64()
    }

    static public func mulWordAddTo(len: Int64, x: Int64, y: Array<Int64>, yOff: Int64, z: Array<Int64>, zOff: Int64): Int64 {
    let c: Int64 = 0, xVal = x & M
    let i: Int64 = 0
    while (true) {
        c += xVal * (y[yOff + i] & M) + (z[zOff + i] & M)
        z[zOff + i] = (int)c
        c >>>= 32
        if (!(++i < len)) {
            break
        }
    }
    return c.toInt64()
    }

    static public func mulWordDwordAddAt(len: Int64, x: Int64, y: Int64, z: Array<Int64>, zPos: Int64): Int64 {
    // assert zPos <= (len - 3);
    (if(en - 3);        long c = 0, xVal = x & M;        c += xVal * (y & M) + (z[zPos + 0] & M);        z[zPos + 0] = (int)c;        c >>>= 32;        c += xVal * (y >>> 32) + (z[zPos + 1] & M);        z[zPos + 1] = (int)c;        c >>>= 32;        c += (z[zPos + 2] & M);        z[zPos + 2] = (int)c;        c >>>= 32;        return c == 0) { 0 } else { incAt(len, z, zPos + 3) })
    }

    static public func shiftDownBit(len: Int64, z: Array<Int64>, c: Int64): Int64 {
    let i: Int64 = len
    while (--i >= 0)        {
            int next = z[i];
            z[i] = (next >>> 1) | (c << 31) {
        c = next
    }
    return c << 31
    }

    static public func shiftDownBits(len: Int64, z: Array<Int64>, bits: Int64, c: Int64): Int64 {
    //        assert bits > 0 && bits < 32;
    let i: Int64 = len
    while (--i >= 0)        {
            int next = z[i];
            z[i] = (next >>> bits) | (c << -bits) {
        c = next
    }
    return c << -bits
    }

    static public func shiftDownWord(len: Int64, z: Array<Int64>, c: Int64): Int64 {
    let i: Int64 = len
    while (--i >= 0) {
        let next: Int64 = z[i]
        z[i] = c
        c = next
    }
    return c
    }

    static public func shiftUpBit(len: Int64, z: Array<Int64>, c: Int64): Int64 {
    for (i in 0..len) {
        let next: Int64 = z[i]
        z[i] = (next << 1) | (c >>> 31)
        c = next
    }
    return c >>> 31
    }

    static public func shiftUpBit64(len: Int64, x: Array<Int64>, xOff: Int64, c: Int64, z: Array<Int64>, zOff: Int64): Int64 {
    for (i in 0..len) {
        let next: Int64 = x[xOff + i]
        z[zOff + i] = (next << 1) | (c >>> 63)
        c = next
    }
    return c >>> 63
    }

    static public func shiftUpBits(len: Int64, z: Array<Int64>, bits: Int64, c: Int64): Int64 {
    //        assert bits > 0 && bits < 32;
    for (i in 0..len) {
        let next: Int64 = z[i]
        z[i] = (next << bits) | (c >>> -bits)
        c = next
    }
    return c >>> -bits
    }

    static public func shiftUpBits64(len: Int64, z: Array<Int64>, zOff: Int64, bits: Int64, c: Int64): Int64 {
    //        assert bits > 0 && bits < 64;
    for (i in 0..len) {
        let next: Int64 = z[zOff + i]
        z[zOff + i] = (next << bits) | (c >>> -bits)
        c = next
    }
    return c >>> -bits
    }

    static public func square(len: Int64, x: Array<Int64>, zz: Array<Int64>) {
    let extLen: Int64 = len << 1
    let c: Int64 = 0
    let j: Int64 = len, k = extLen
    while (true) {
        let xVal: Int64 = (x[--j] & M)
        let p: Int64 = xVal * xVal
        zz[--k] = (c << 31) | (int)(p >>> 33)
        zz[--k] = (int)(p >>> 1)
        c = (int)p
        if (!(j > 0)) {
            break
        }
    }
    let d: Int64 = 0L
    let zzPos: Int64 = 2
    for (i in 0..len) {
        d += squareWordAddTo(x, i, zz) & M
        d += zz[zzPos] & M
        zz[zzPos++] = (int)d
        d >>>= 32
        d += zz[zzPos] & M
        zz[zzPos++] = (int)d
        d >>>= 32
    }
    //        assert 0L == d;
    shiftUpBit(extLen, zz, x[0] << 31)
    }

    static public func squareWordAddTo(x: Array<Int64>, xPos: Int64, z: Array<Int64>): Int64 {
    let c: Int64 = 0, xVal = x[xPos] & M
    let i: Int64 = 0
    while (true) {
        c += xVal * (x[i] & M) + (z[xPos + i] & M)
        z[xPos + i] = (int)c
        c >>>= 32
        if (!(++i < xPos)) {
            break
        }
    }
    return c.toInt64()
    }

    static public func sub(len: Int64, x: Array<Int64>, y: Array<Int64>, z: Array<Int64>): Int64 {
    let c: Int64 = 0
    for (i in 0..len) {
        c += (x[i] & M) - (y[i] & M)
        z[i] = (int)c
        c >>= 32
    }
    return c.toInt64()
    }

    static public func sub33At(len: Int64, x: Int64, z: Array<Int64>, zPos: Int64): Int64 {
    // assert zPos <= (len - 2);
    (if(en - 2);        long c = (z[zPos + 0] & M) - (x & M);        z[zPos + 0] = (int)c;        c >>= 32;        c += (z[zPos + 1] & M) - 1;        z[zPos + 1] = (int)c;        c >>= 32;        return c == 0) { 0 } else { decAt(len, z, zPos + 2) })
    }

    static public func sub33From(len: Int64, x: Int64, z: Array<Int64>): Int64 {
    let c: Int64 = (z[0] & M) - (x & M)
    z[0] = (int)c
    c >>= 32
    c += (z[1] & M) - 1
    z[1] = (int)c
    c >>= 32
    return (if(c == 0) { 0 } else { decAt(len, z, 2) })
    }

    static public func subBothFrom(len: Int64, x: Array<Int64>, y: Array<Int64>, z: Array<Int64>): Int64 {
    let c: Int64 = 0
    for (i in 0..len) {
        c += (z[i] & M) - (x[i] & M) - (y[i] & M)
        z[i] = (int)c
        c >>= 32
    }
    return c.toInt64()
    }

    static public func subDWordAt(len: Int64, x: Int64, z: Array<Int64>, zPos: Int64): Int64 {
    // assert zPos <= (len - 2);
    (if(en - 2);        long c = (z[zPos + 0] & M) - (x & M);        z[zPos + 0] = (int)c;        c >>= 32;        c += (z[zPos + 1] & M) - (x >>> 32);        z[zPos + 1] = (int)c;        c >>= 32;        return c == 0) { 0 } else { decAt(len, z, zPos + 2) })
    }

    static public func subDWordFrom(len: Int64, x: Int64, z: Array<Int64>): Int64 {
    let c: Int64 = (z[0] & M) - (x & M)
    z[0] = (int)c
    c >>= 32
    c += (z[1] & M) - (x >>> 32)
    z[1] = (int)c
    c >>= 32
    return (if(c == 0) { 0 } else { decAt(len, z, 2) })
    }

    static public func subFrom(len: Int64, x: Array<Int64>, z: Array<Int64>): Int64 {
    let c: Int64 = 0
    for (i in 0..len) {
        c += (z[i] & M) - (x[i] & M)
        z[i] = (int)c
        c >>= 32
    }
    return c.toInt64()
    }

    static public func subWordAt(len: Int64, x: Int64, z: Array<Int64>, zPos: Int64): Int64 {
    // assert zPos <= (len - 1);
    (if(en - 1);        long c = (z[zPos] & M) - (x & M);        z[zPos] = (int)c;        c >>= 32;        return c == 0) { 0 } else { decAt(len, z, zPos + 1) })
    }

    static public func subWordFrom(len: Int64, x: Int64, z: Array<Int64>): Int64 {
    let c: Int64 = (z[0] & M) - (x & M)
    z[0] = (int)c
    c >>= 32
    return (if(c == 0) { 0 } else { decAt(len, z, 1) })
    }

    static public func toBigInteger(len: Int64, x: Array<Int64>): BigInt {
    let bs: Array<Int8> = Array<Int8>(len << 2)
    for (i in 0..len) {
        let x_i: Int64 = x[i]
        if (x_i != 0)            {
                Pack.intToBigEndian(x_i, bs, (len - 1 - i) << 2) {
        }
    }
    return BigInt(1, bs)
    }

    static public func xor(len: Int64, x: Array<Int64>, y: Int64, z: Array<Int64>) {
    for (i in 0..len) {
        z[i] = x[i] ^ y
    }
    }

    static public func xor64(len: Int64, x: Array<Int64>, y: Int64, z: Array<Int64>) {
    for (i in 0..len) {
        z[i] = x[i] ^ y
    }
    }

    static public func xorBothTo(len: Int64, x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    for (i in 0..len) {
        z[i] ^= x[i] ^ y[i]
    }
    }

    static public func xorBothTo64(len: Int64, x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    for (i in 0..len) {
        z[i] ^= x[i] ^ y[i]
    }
    }

    static public func xorTo(len: Int64, x: Array<Int64>, z: Array<Int64>) {
    for (i in 0..len) {
        z[i] ^= x[i]
    }
    }

    static public func xorTo64(len: Int64, x: Array<Int64>, z: Array<Int64>) {
    for (i in 0..len) {
        z[i] ^= x[i]
    }
    }

    static public func xorToEachOther(len: Int64, u: Array<Int64>, v: Array<Int64>) {
    for (i in 0..len) {
        let t: Int64 = u[i] ^ v[i]
        u[i] = t
        v[i] = t
    }
    }

    static public func xorToEachOther64(len: Int64, u: Array<Int64>, v: Array<Int64>) {
    for (i in 0..len) {
        let t: Int64 = u[i] ^ v[i]
        u[i] = t
        v[i] = t
    }
    }

    static public func zero(len: Int64, z: Array<Int64>) {
    for (i in 0..len) {
        z[i] = 0
    }
    }

    static public func zero64(len: Int64, z: Array<Int64>) {
    for (i in 0..len) {
        z[i] = 0L
    }
    }

}