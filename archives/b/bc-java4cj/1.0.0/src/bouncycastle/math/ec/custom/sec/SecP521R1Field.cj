// SecP521R1Field.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP521R1Field
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::raw::Mod
use bouncycastle::math::raw::Nat
use bouncycastle::math::raw::Nat512
use bouncycastle::util::Pack
use std::math
use std::security

class SecP521R1Field {

    static public func add(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat.append(16, x, y, z) + x[16] + y[16]
    if (c > P16 || (c == P16 && Nat.eq(16, z, P)))        {
            c += Nat.inc(16, z) {
        ;
            c &= P16
    }
    z[16] = c
    }

    static public func addOne(x: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat.inc(16, x, z) + x[16]
    if (c > P16 || (c == P16 && Nat.eq(16, z, P)))        {
            c += Nat.inc(16, z) {
        ;
            c &= P16
    }
    z[16] = c
    }

    static public func fromBigInteger(x: BigInt): Array<Int64> {
    let z: Array<Int64> = Nat.fromBigInteger(521, x)
    if (Nat.eq(17, z, P))        {
            Nat.zero(17, z) {
    }
    return z
    }

    static public func half(x: Array<Int64>, z: Array<Int64>) {
    let x16: Int64 = x[16]
    let c: Int64 = Nat.shiftDownBit(16, x, x16, z)
    z[16] = (x16 >>> 1) | (c >>> 23)
    }

    static public func inv(x: Array<Int64>, z: Array<Int64>) {
    Mod.checkedModOddInverse(P, x, z)
    }

    static public func isZero(x: Array<Int64>): Int64 {
    return Nat.equalToZero(17, x)
    }

    static public func multiply(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat.create(33)
    implMultiply(x, y, tt)
    reduce(tt, z)
    }

    static public func negate(x: Array<Int64>, z: Array<Int64>) {
    if (0 != isZero(x))        {
            Nat.sub(17, P, P, z) {
    }
    else        {
            Nat.sub(17, P, x, z);
        }
    }

    static public func random(r: SecureRandom, z: Array<Int64>) {
    let bb: Array<Int8> = Array<Int8>(17 * 4)
    while (true) {
        r.nextBytes(bb)
        Pack.littleEndianToInt(bb, 0, z, 0, 17)
        z[16] &= P16
        if (!(0 == Nat.lessThan(17, z, P))) {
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
    //        assert xx[32] >>> 18 == 0;
    let xx32: Int64 = xx[32]
    let c: Int64 = Nat.shiftDownBits(16, xx, 16, 9, xx32, z, 0) >>> 23
    c += xx32 >>> 9
    c += Nat.addTo(16, xx, z)
    if (c > P16 || (c == P16 && Nat.eq(16, z, P)))        {
            c += Nat.inc(16, z) {
        ;
            c &= P16
    }
    z[16] = c
    }

    static public func reduce23(z: Array<Int64>) {
    let z16: Int64 = z[16]
    let c: Int64 = Nat.addWordTo(16, z16 >>> 9, z) + (z16 & P16)
    if (c > P16 || (c == P16 && Nat.eq(16, z, P)))        {
            c += Nat.inc(16, z) {
        ;
            c &= P16
    }
    z[16] = c
    }

    static public func square(x: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat.create(33)
    implSquare(x, tt)
    reduce(tt, z)
    }

    static public func squareN(x: Array<Int64>, n: Int64, z: Array<Int64>) {
    //        assert n > 0;
    let tt: Array<Int64> = Nat.create(33)
    implSquare(x, tt)
    reduce(tt, z)
    while (--n > 0)        {
            implSquare(z, tt);
            reduce(tt, z) {
    }
    }

    static public func subtract(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat.sub(16, x, y, z) + x[16] - y[16]
    if (c < 0)        {
            c += Nat.dec(16, z) {
        ;
            c &= P16
    }
    z[16] = c
    }

    static public func twice(x: Array<Int64>, z: Array<Int64>) {
    let x16: Int64 = x[16]
    let c: Int64 = Nat.shiftUpBit(16, x, x16 << 23, z) | (x16 << 1)
    z[16] = c & P16
    }

    static public func implMultiply(x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>) {
    Nat512.mul(x, y, zz)
    let x16: Int64 = x[16], y16 = y[16]
    zz[32] = Nat.mul31BothAdd(16, x16, y, y16, x, zz, 16) + (x16 * y16)
    }

    static public func implSquare(x: Array<Int64>, zz: Array<Int64>) {
    Nat512.square(x, zz)
    let x16: Int64 = x[16]
    zz[32] = Nat.mulWordAddTo(16, x16 << 1, x, 0, zz, 16) + (x16 * x16)
    }

}