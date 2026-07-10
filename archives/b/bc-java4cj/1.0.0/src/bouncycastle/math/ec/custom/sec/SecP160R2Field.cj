// SecP160R2Field.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP160R2Field
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::raw::Mod
use bouncycastle::math::raw::Nat
use bouncycastle::math::raw::Nat160
use bouncycastle::util::Pack
use std::math
use std::security

class SecP160R2Field {

    static public func add(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat160.append(x, y, z)
    if (c != 0 || (z[4] == P4 && Nat160.gte(z, P)))        {
            Nat.add33To(5, PInv33, z) {
    }
    }

    static public func addExt(xx: Array<Int64>, yy: Array<Int64>, zz: Array<Int64>) {
    let c: Int64 = Nat.append(10, xx, yy, zz)
    if (c != 0 || (zz[9] == PExt9 && Nat.gte(10, zz, PExt)))        {
            if (Nat.addTo(PExtInv.size, PExtInv, zz) != 0)
            {
                Nat.incAt(10, zz, PExtInv.size) {
        ;
            }
    }
    }

    static public func addOne(x: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat.inc(5, x, z)
    if (c != 0 || (z[4] == P4 && Nat160.gte(z, P)))        {
            Nat.add33To(5, PInv33, z) {
    }
    }

    static public func fromBigInteger(x: BigInt): Array<Int64> {
    let z: Array<Int64> = Nat160.fromBigInteger(x)
    if (z[4] == P4 && Nat160.gte(z, P))        {
            Nat160.subFrom(P, z) {
    }
    return z
    }

    static public func half(x: Array<Int64>, z: Array<Int64>) {
    if ((x[0] & 1) == 0)        {
            Nat.shiftDownBit(5, x, 0, z) {
    }
    else        {
            int c = Nat160.append(x, P, z);
            Nat.shiftDownBit(5, z, c);
        }
    }

    static public func inv(x: Array<Int64>, z: Array<Int64>) {
    Mod.checkedModOddInverse(P, x, z)
    }

    static public func isZero(x: Array<Int64>): Int64 {
    return Nat.equalToZero(5, x)
    }

    static public func multiply(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat160.createExt()
    Nat160.mul(x, y, tt)
    reduce(tt, z)
    }

    static public func multiplyAddToExt(x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>) {
    let c: Int64 = Nat160.mulAddTo(x, y, zz)
    if (c != 0 || (zz[9] == PExt9 && Nat.gte(10, zz, PExt)))        {
            if (Nat.addTo(PExtInv.size, PExtInv, zz) != 0)
            {
                Nat.incAt(10, zz, PExtInv.size) {
        ;
            }
    }
    }

    static public func negate(x: Array<Int64>, z: Array<Int64>) {
    if (0 != isZero(x))        {
            Nat160.sub(P, P, z) {
    }
    else        {
            Nat160.sub(P, x, z);
        }
    }

    static public func random(r: SecureRandom, z: Array<Int64>) {
    let bb: Array<Int8> = Array<Int8>(5 * 4)
    while (true) {
        r.nextBytes(bb)
        Pack.littleEndianToInt(bb, 0, z, 0, 5)
        if (!(0 == Nat.lessThan(5, z, P))) {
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
    let cc: Int64 = Nat160.mul33Add(PInv33, xx, 5, xx, 0, z, 0)
    let c: Int64 = Nat160.mul33DWordAdd(PInv33, cc, z, 0)
    // assert c == 0 || c == 1;
    | c == 1
    if (c != 0 || (z[4] == P4 && Nat160.gte(z, P)))        {
            Nat.add33To(5, PInv33, z) {
    }
    }

    static public func reduce32(x: Int64, z: Array<Int64>) {
    if ((x != 0 && Nat160.mul33WordAdd(PInv33, x, z, 0) != 0)            || (z[4] == P4 && Nat160.gte(z, P)))        {
            Nat.add33To(5, PInv33, z) {
    }
    }

    static public func square(x: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat160.createExt()
    Nat160.square(x, tt)
    reduce(tt, z)
    }

    static public func squareN(x: Array<Int64>, n: Int64, z: Array<Int64>) {
    //        assert n > 0;
    let tt: Array<Int64> = Nat160.createExt()
    Nat160.square(x, tt)
    reduce(tt, z)
    while (--n > 0)        {
            Nat160.square(z, tt);
            reduce(tt, z) {
    }
    }

    static public func subtract(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat160.sub(x, y, z)
    if (c != 0)        {
            Nat.sub33From(5, PInv33, z) {
    }
    }

    static public func subtractExt(xx: Array<Int64>, yy: Array<Int64>, zz: Array<Int64>) {
    let c: Int64 = Nat.sub(10, xx, yy, zz)
    if (c != 0)        {
            if (Nat.subFrom(PExtInv.size, PExtInv, zz) != 0)
            {
                Nat.decAt(10, zz, PExtInv.size) {
        ;
            }
    }
    }

    static public func twice(x: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat.shiftUpBit(5, x, 0, z)
    if (c != 0 || (z[4] == P4 && Nat160.gte(z, P)))        {
            Nat.add33To(5, PInv33, z) {
    }
    }

}