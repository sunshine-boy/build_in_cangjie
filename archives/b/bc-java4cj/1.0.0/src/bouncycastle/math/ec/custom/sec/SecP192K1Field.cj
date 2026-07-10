// SecP192K1Field.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP192K1Field
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::raw::Mod
use bouncycastle::math::raw::Nat
use bouncycastle::math::raw::Nat192
use bouncycastle::util::Pack
use std::math
use std::security

class SecP192K1Field {

    static public func add(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat192.append(x, y, z)
    if (c != 0 || (z[5] == P5 && Nat192.gte(z, P)))        {
            Nat.add33To(6, PInv33, z) {
    }
    }

    static public func addExt(xx: Array<Int64>, yy: Array<Int64>, zz: Array<Int64>) {
    let c: Int64 = Nat.append(12, xx, yy, zz)
    if (c != 0 || (zz[11] == PExt11 && Nat.gte(12, zz, PExt)))        {
            if (Nat.addTo(PExtInv.size, PExtInv, zz) != 0)
            {
                Nat.incAt(12, zz, PExtInv.size) {
        ;
            }
    }
    }

    static public func addOne(x: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat.inc(6, x, z)
    if (c != 0 || (z[5] == P5 && Nat192.gte(z, P)))        {
            Nat.add33To(6, PInv33, z) {
    }
    }

    static public func fromBigInteger(x: BigInt): Array<Int64> {
    let z: Array<Int64> = Nat192.fromBigInteger(x)
    if (z[5] == P5 && Nat192.gte(z, P))        {
            Nat192.subFrom(P, z) {
    }
    return z
    }

    static public func half(x: Array<Int64>, z: Array<Int64>) {
    if ((x[0] & 1) == 0)        {
            Nat.shiftDownBit(6, x, 0, z) {
    }
    else        {
            int c = Nat192.append(x, P, z);
            Nat.shiftDownBit(6, z, c);
        }
    }

    static public func inv(x: Array<Int64>, z: Array<Int64>) {
    Mod.checkedModOddInverse(P, x, z)
    }

    static public func isZero(x: Array<Int64>): Int64 {
    return Nat.equalToZero(6, x)
    }

    static public func multiply(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat192.createExt()
    Nat192.mul(x, y, tt)
    reduce(tt, z)
    }

    static public func multiplyAddToExt(x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>) {
    let c: Int64 = Nat192.mulAddTo(x, y, zz)
    if (c != 0 || (zz[11] == PExt11 && Nat.gte(12, zz, PExt)))        {
            if (Nat.addTo(PExtInv.size, PExtInv, zz) != 0)
            {
                Nat.incAt(12, zz, PExtInv.size) {
        ;
            }
    }
    }

    static public func negate(x: Array<Int64>, z: Array<Int64>) {
    if (0 != isZero(x))        {
            Nat192.sub(P, P, z) {
    }
    else        {
            Nat192.sub(P, x, z);
        }
    }

    static public func random(r: SecureRandom, z: Array<Int64>) {
    let bb: Array<Int8> = Array<Int8>(6 * 4)
    while (true) {
        r.nextBytes(bb)
        Pack.littleEndianToInt(bb, 0, z, 0, 6)
        if (!(0 == Nat.lessThan(6, z, P))) {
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
    let cc: Int64 = Nat192.mul33Add(PInv33, xx, 6, xx, 0, z, 0)
    let c: Int64 = Nat192.mul33DWordAdd(PInv33, cc, z, 0)
    // assert c == 0L || c == 1L;
    c == 1L
    if (c != 0 || (z[5] == P5 && Nat192.gte(z, P)))        {
            Nat.add33To(6, PInv33, z) {
    }
    }

    static public func reduce32(x: Int64, z: Array<Int64>) {
    if ((x != 0 && Nat192.mul33WordAdd(PInv33, x, z, 0) != 0)            || (z[5] == P5 && Nat192.gte(z, P)))        {
            Nat.add33To(6, PInv33, z) {
    }
    }

    static public func square(x: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat192.createExt()
    Nat192.square(x, tt)
    reduce(tt, z)
    }

    static public func squareN(x: Array<Int64>, n: Int64, z: Array<Int64>) {
    //        assert n > 0;
    let tt: Array<Int64> = Nat192.createExt()
    Nat192.square(x, tt)
    reduce(tt, z)
    while (--n > 0)        {
            Nat192.square(z, tt);
            reduce(tt, z) {
    }
    }

    static public func subtract(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat192.sub(x, y, z)
    if (c != 0)        {
            Nat.sub33From(6, PInv33, z) {
    }
    }

    static public func subtractExt(xx: Array<Int64>, yy: Array<Int64>, zz: Array<Int64>) {
    let c: Int64 = Nat.sub(12, xx, yy, zz)
    if (c != 0)        {
            if (Nat.subFrom(PExtInv.size, PExtInv, zz) != 0)
            {
                Nat.decAt(12, zz, PExtInv.size) {
        ;
            }
    }
    }

    static public func twice(x: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat.shiftUpBit(6, x, 0, z)
    if (c != 0 || (z[5] == P5 && Nat192.gte(z, P)))        {
            Nat.add33To(6, PInv33, z) {
    }
    }

}