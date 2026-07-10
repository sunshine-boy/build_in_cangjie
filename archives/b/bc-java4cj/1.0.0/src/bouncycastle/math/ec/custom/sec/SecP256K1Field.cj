// SecP256K1Field.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP256K1Field
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::raw::Mod
use bouncycastle::math::raw::Nat
use bouncycastle::math::raw::Nat256
use bouncycastle::util::Pack
use std::math
use std::security

class SecP256K1Field {

    static public func add(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat256.append(x, y, z)
    if (c != 0 || (z[7] == P7 && Nat256.gte(z, P)))        {
            Nat.add33To(8, PInv33, z) {
    }
    }

    static public func addExt(xx: Array<Int64>, yy: Array<Int64>, zz: Array<Int64>) {
    let c: Int64 = Nat.append(16, xx, yy, zz)
    if (c != 0 || (zz[15] == PExt15 && Nat.gte(16, zz, PExt)))        {
            if (Nat.addTo(PExtInv.size, PExtInv, zz) != 0)
            {
                Nat.incAt(16, zz, PExtInv.size) {
        ;
            }
    }
    }

    static public func addOne(x: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat.inc(8, x, z)
    if (c != 0 || (z[7] == P7 && Nat256.gte(z, P)))        {
            Nat.add33To(8, PInv33, z) {
    }
    }

    static public func fromBigInteger(x: BigInt): Array<Int64> {
    let z: Array<Int64> = Nat256.fromBigInteger(x)
    if (z[7] == P7 && Nat256.gte(z, P))        {
            Nat256.subFrom(P, z) {
    }
    return z
    }

    static public func half(x: Array<Int64>, z: Array<Int64>) {
    if ((x[0] & 1) == 0)        {
            Nat.shiftDownBit(8, x, 0, z) {
    }
    else        {
            int c = Nat256.append(x, P, z);
            Nat.shiftDownBit(8, z, c);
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
    let c: Int64 = Nat256.mulAddTo(x, y, zz)
    if (c != 0 || (zz[15] == PExt15 && Nat.gte(16, zz, PExt)))        {
            if (Nat.addTo(PExtInv.size, PExtInv, zz) != 0)
            {
                Nat.incAt(16, zz, PExtInv.size) {
        ;
            }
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
    let cc: Int64 = Nat256.mul33Add(PInv33, xx, 8, xx, 0, z, 0)
    let c: Int64 = Nat256.mul33DWordAdd(PInv33, cc, z, 0)
    // assert c == 0L || c == 1L;
    c == 1L
    if (c != 0 || (z[7] == P7 && Nat256.gte(z, P)))        {
            Nat.add33To(8, PInv33, z) {
    }
    }

    static public func reduce32(x: Int64, z: Array<Int64>) {
    if ((x != 0 && Nat256.mul33WordAdd(PInv33, x, z, 0) != 0)            || (z[7] == P7 && Nat256.gte(z, P)))        {
            Nat.add33To(8, PInv33, z) {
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
            Nat.sub33From(8, PInv33, z) {
    }
    }

    static public func subtractExt(xx: Array<Int64>, yy: Array<Int64>, zz: Array<Int64>) {
    let c: Int64 = Nat.sub(16, xx, yy, zz)
    if (c != 0)        {
            if (Nat.subFrom(PExtInv.size, PExtInv, zz) != 0)
            {
                Nat.decAt(16, zz, PExtInv.size) {
        ;
            }
    }
    }

    static public func twice(x: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat.shiftUpBit(8, x, 0, z)
    if (c != 0 || (z[7] == P7 && Nat256.gte(z, P)))        {
            Nat.add33To(8, PInv33, z) {
    }
    }

}