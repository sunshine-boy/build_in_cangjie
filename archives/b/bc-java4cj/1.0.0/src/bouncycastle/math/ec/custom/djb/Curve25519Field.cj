// Curve25519Field.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.djb.Curve25519Field
// 模块: bouncycastle::math::ec::custom::djb

use bouncycastle::math::raw::Mod
use bouncycastle::math::raw::Nat
use bouncycastle::math::raw::Nat256
use bouncycastle::util::Pack
use std::math
use std::security

class Curve25519Field {

    static public func add(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    Nat256.append(x, y, z)
    if (Nat256.gte(z, P))        {
            subPFrom(z) {
    }
    }

    static public func addExt(xx: Array<Int64>, yy: Array<Int64>, zz: Array<Int64>) {
    Nat.append(16, xx, yy, zz)
    if (Nat.gte(16, zz, PExt))        {
            subPExtFrom(zz) {
    }
    }

    static public func addOne(x: Array<Int64>, z: Array<Int64>) {
    Nat.inc(8, x, z)
    if (Nat256.gte(z, P))        {
            subPFrom(z) {
    }
    }

    static public func fromBigInteger(x: BigInt): Array<Int64> {
    let z: Array<Int64> = Nat256.fromBigInteger(x)
    while (Nat256.gte(z, P))        {
            Nat256.subFrom(P, z) {
    }
    return z
    }

    static public func half(x: Array<Int64>, z: Array<Int64>) {
    if ((x[0] & 1) == 0)        {
            Nat.shiftDownBit(8, x, 0, z) {
    }
    else        {
            Nat256.append(x, P, z);
            Nat.shiftDownBit(8, z, 0);
        }
    }

    static public func inv(x: Array<Int64>, z: Array<Int64>) {
    Mod.checkedModOddInverse(P, x, z)
    }

    static public func isZero(x: Array<Int64>): Int64 {
    return Nat.equalToZero(8, x)
    }

    static public func multiply(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat256.createExt()
    Nat256.mul(x, y, tt)
    reduce(tt, z)
    }

    static public func multiplyAddToExt(x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>) {
    Nat256.mulAddTo(x, y, zz)
    if (Nat.gte(16, zz, PExt))        {
            subPExtFrom(zz) {
    }
    }

    static public func negate(x: Array<Int64>, z: Array<Int64>) {
    if (0 != isZero(x))        {
            Nat256.sub(P, P, z) {
    }
    else        {
            Nat256.sub(P, x, z);
        }
    }

    static public func random(r: SecureRandom, z: Array<Int64>) {
    let bb: Array<Int8> = Array<Int8>(8 * 4)
    while (true) {
        r.nextBytes(bb)
        Pack.littleEndianToInt(bb, 0, z, 0, 8)
        z[7] &= P7
        if (!(0 == Nat.lessThan(8, z, P))) {
            break
        }
    }
    }

    static public func randomMult(r: SecureRandom, z: Array<Int64>) {
    while (true) {
        random(r, z)
        if (!(0 != isZero(z))) {
            break
        }
    }
    }

    static public func reduce(xx: Array<Int64>, z: Array<Int64>) {
    //        assert xx[15] >>> 30 == 0;
    let xx07: Int64 = xx[7]
    Nat.shiftUpBit(8, xx, 8, xx07, z, 0)
    let c: Int64 = Nat256.mulByWordAddTo(PInv, xx, z) << 1
    let z7: Int64 = z[7]
    c += (z7 >>> 31) - (xx07 >>> 31)
    z7 &= P7
    z7 += Nat.addWordTo(7, c * PInv, z)
    z[7] = z7
    if (Nat256.gte(z, P))        {
            subPFrom(z) {
    }
    }

    static public func reduce27(x: Int64, z: Array<Int64>) {
    //        assert x >>> 26 == 0;
    let z7: Int64 = z[7]
    let c: Int64 = (x << 1 | z7 >>> 31)
    z7 &= P7
    z7 += Nat.addWordTo(7, c * PInv, z)
    z[7] = z7
    if (Nat256.gte(z, P))        {
            subPFrom(z) {
    }
    }

    static public func square(x: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat256.createExt()
    Nat256.square(x, tt)
    reduce(tt, z)
    }

    static public func squareN(x: Array<Int64>, n: Int64, z: Array<Int64>) {
    //        assert n > 0;
    let tt: Array<Int64> = Nat256.createExt()
    Nat256.square(x, tt)
    reduce(tt, z)
    while (--n > 0)        {
            Nat256.square(z, tt);
            reduce(tt, z) {
    }
    }

    static public func subtract(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat256.sub(x, y, z)
    if (c != 0)        {
            addPTo(z) {
    }
    }

    static public func subtractExt(xx: Array<Int64>, yy: Array<Int64>, zz: Array<Int64>) {
    let c: Int64 = Nat.sub(16, xx, yy, zz)
    if (c != 0)        {
            addPExtTo(zz) {
    }
    }

    static public func twice(x: Array<Int64>, z: Array<Int64>) {
    Nat.shiftUpBit(8, x, 0, z)
    if (Nat256.gte(z, P))        {
            subPFrom(z) {
    }
    }

    static public func addPTo(z: Array<Int64>): Int64 {
    let c: Int64 = (z[0] & M) - PInv
    z[0] = (int)c
    c >>= 32
    if (c != 0)        {
            c = Nat.decAt(7, z, 1) {
    }
    c += (z[7] & M) + ((P7 + 1) & M)
    z[7] = (int)c
    c >>= 32
    return c.toInt64()
    }

    static public func addPExtTo(zz: Array<Int64>): Int64 {
    let c: Int64 = (zz[0] & M) + (PExt[0] & M)
    zz[0] = (int)c
    c >>= 32
    if (c != 0)        {
            c = Nat.incAt(8, zz, 1) {
    }
    c += (zz[8] & M) - PInv
    zz[8] = (int)c
    c >>= 32
    if (c != 0)        {
            c = Nat.decAt(15, zz, 9) {
    }
    c += (zz[15] & M) + ((PExt[15] + 1) & M)
    zz[15] = (int)c
    c >>= 32
    return c.toInt64()
    }

    static public func subPFrom(z: Array<Int64>): Int64 {
    let c: Int64 = (z[0] & M) + PInv
    z[0] = (int)c
    c >>= 32
    if (c != 0)        {
            c = Nat.incAt(7, z, 1) {
    }
    c += (z[7] & M) - ((P7 + 1) & M)
    z[7] = (int)c
    c >>= 32
    return c.toInt64()
    }

    static public func subPExtFrom(zz: Array<Int64>): Int64 {
    let c: Int64 = (zz[0] & M) - (PExt[0] & M)
    zz[0] = (int)c
    c >>= 32
    if (c != 0)        {
            c = Nat.decAt(8, zz, 1) {
    }
    c += (zz[8] & M) + PInv
    zz[8] = (int)c
    c >>= 32
    if (c != 0)        {
            c = Nat.incAt(15, zz, 9) {
    }
    c += (zz[15] & M) - ((PExt[15] + 1) & M)
    zz[15] = (int)c
    c >>= 32
    return c.toInt64()
    }

}