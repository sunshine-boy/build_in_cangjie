// SecP224R1Field.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP224R1Field
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::raw::Mod
use bouncycastle::math::raw::Nat
use bouncycastle::math::raw::Nat224
use bouncycastle::util::Pack
use std::math
use std::security

class SecP224R1Field {

    static public func add(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat224.append(x, y, z)
    if (c != 0 || (z[6] == P6 && Nat224.gte(z, P)))        {
            addPInvTo(z) {
    }
    }

    static public func addExt(xx: Array<Int64>, yy: Array<Int64>, zz: Array<Int64>) {
    let c: Int64 = Nat.append(14, xx, yy, zz)
    if (c != 0 || (zz[13] == PExt13 && Nat.gte(14, zz, PExt)))        {
            if (Nat.addTo(PExtInv.size, PExtInv, zz) != 0)
            {
                Nat.incAt(14, zz, PExtInv.size) {
        ;
            }
    }
    }

    static public func addOne(x: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat.inc(7, x, z)
    if (c != 0 || (z[6] == P6 && Nat224.gte(z, P)))        {
            addPInvTo(z) {
    }
    }

    static public func fromBigInteger(x: BigInt): Array<Int64> {
    let z: Array<Int64> = Nat224.fromBigInteger(x)
    if (z[6] == P6 && Nat224.gte(z, P))        {
            Nat224.subFrom(P, z) {
    }
    return z
    }

    static public func half(x: Array<Int64>, z: Array<Int64>) {
    if ((x[0] & 1) == 0)        {
            Nat.shiftDownBit(7, x, 0, z) {
    }
    else        {
            int c = Nat224.append(x, P, z);
            Nat.shiftDownBit(7, z, c);
        }
    }

    static public func inv(x: Array<Int64>, z: Array<Int64>) {
    Mod.checkedModOddInverse(P, x, z)
    }

    static public func isZero(x: Array<Int64>): Int64 {
    return Nat.equalToZero(7, x)
    }

    static public func multiply(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat224.createExt()
    Nat224.mul(x, y, tt)
    reduce(tt, z)
    }

    static public func multiplyAddToExt(x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>) {
    let c: Int64 = Nat224.mulAddTo(x, y, zz)
    if (c != 0 || (zz[13] == PExt13 && Nat.gte(14, zz, PExt)))        {
            if (Nat.addTo(PExtInv.size, PExtInv, zz) != 0)
            {
                Nat.incAt(14, zz, PExtInv.size) {
        ;
            }
    }
    }

    static public func negate(x: Array<Int64>, z: Array<Int64>) {
    if (0 != isZero(x))        {
            Nat224.sub(P, P, z) {
    }
    else        {
            Nat224.sub(P, x, z);
        }
    }

    static public func random(r: SecureRandom, z: Array<Int64>) {
    let bb: Array<Int8> = Array<Int8>(7 * 4)
    while (true) {
        r.nextBytes(bb)
        Pack.littleEndianToInt(bb, 0, z, 0, 7)
        if (!(0 == Nat.lessThan(7, z, P))) {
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
    let xx10: Int64 = xx[10] & M, xx11 = xx[11] & M, xx12 = xx[12] & M, xx13 = xx[13] & M
    final long n = 1
    let t0: Int64 = (xx[7] & M) + xx11 - n
    let t1: Int64 = (xx[8] & M) + xx12
    let t2: Int64 = (xx[9] & M) + xx13
    let cc: Int64 = 0
    cc += (xx[0] & M) - t0
    let z0: Int64 = cc & M
    cc >>= 32
    cc += (xx[1] & M) - t1
    z[1] = (int)cc
    cc >>= 32
    cc += (xx[2] & M) - t2
    z[2] = (int)cc
    cc >>= 32
    cc += (xx[3] & M) + t0 - xx10
    let z3: Int64 = cc & M
    cc >>= 32
    cc += (xx[4] & M) + t1 - xx11
    z[4] = (int)cc
    cc >>= 32
    cc += (xx[5] & M) + t2 - xx12
    z[5] = (int)cc
    cc >>= 32
    cc += (xx[6] & M) + xx10 - xx13
    z[6] = (int)cc
    cc >>= 32
    cc += n
    //        assert cc >= 0;
    z3 += cc
    z0 -= cc
    z[0] = (int)z0
    cc = z0 >> 32
    if (cc != 0)        {
            cc += (z[1] & M);
            z[1] = (int)cc;
            cc >>= 32;
            cc += (z[2] & M);
            z[2] = (int) {
        cc;
            z3 += cc >> 32
    }
    z[3] = (int)z3
    cc = z3 >> 32
    //        assert cc == 0 || cc == 1;
    if ((cc != 0 && Nat.incAt(7, z, 4) != 0)            || (z[6] == P6 && Nat224.gte(z, P)))        {
            addPInvTo(z) {
    }
    }

    static public func reduce32(x: Int64, z: Array<Int64>) {
    let cc: Int64 = 0
    if (x != 0)        {
            long xx07 = x & M;

            cc += (z[0] & M) - xx07;
            z[0] = (int)cc;
            cc >>= 32;
            if (cc != 0)
            {
                cc += (z[1] & M);
                z[1] = (int)cc;
                cc >>= 32;
                cc += (z[2] & M);
                z[2] = (int)cc;
                cc >>= 32;
            }
            cc += (z[3] & M) + xx07;
            z[3] = (int) {
        cc;
            cc >>= 32;

//            assert cc == 0 || cc == 1
    }
    if ((cc != 0 && Nat.incAt(7, z, 4) != 0)            || (z[6] == P6 && Nat224.gte(z, P)))        {
            addPInvTo(z) {
    }
    }

    static public func square(x: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat224.createExt()
    Nat224.square(x, tt)
    reduce(tt, z)
    }

    static public func squareN(x: Array<Int64>, n: Int64, z: Array<Int64>) {
    //        assert n > 0;
    let tt: Array<Int64> = Nat224.createExt()
    Nat224.square(x, tt)
    reduce(tt, z)
    while (--n > 0)        {
            Nat224.square(z, tt);
            reduce(tt, z) {
    }
    }

    static public func subtract(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat224.sub(x, y, z)
    if (c != 0)        {
            subPInvFrom(z) {
    }
    }

    static public func subtractExt(xx: Array<Int64>, yy: Array<Int64>, zz: Array<Int64>) {
    let c: Int64 = Nat.sub(14, xx, yy, zz)
    if (c != 0)        {
            if (Nat.subFrom(PExtInv.size, PExtInv, zz) != 0)
            {
                Nat.decAt(14, zz, PExtInv.size) {
        ;
            }
    }
    }

    static public func twice(x: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat.shiftUpBit(7, x, 0, z)
    if (c != 0 || (z[6] == P6 && Nat224.gte(z, P)))        {
            addPInvTo(z) {
    }
    }

    static public func addPInvTo(z: Array<Int64>) {
    let c: Int64 = (z[0] & M) - 1
    z[0] = (int)c
    c >>= 32
    if (c != 0)        {
            c += (z[1] & M);
            z[1] = (int)c;
            c >>= 32;
            c += (z[2] & M);
            z[2] = (int) {
        c;
            c >>= 32
    }
    c += (z[3] & M) + 1
    z[3] = (int)c
    c >>= 32
    if (c != 0)        {
            Nat.incAt(7, z, 4) {
    }
    }

    static public func subPInvFrom(z: Array<Int64>) {
    let c: Int64 = (z[0] & M) + 1
    z[0] = (int)c
    c >>= 32
    if (c != 0)        {
            c += (z[1] & M);
            z[1] = (int)c;
            c >>= 32;
            c += (z[2] & M);
            z[2] = (int) {
        c;
            c >>= 32
    }
    c += (z[3] & M) - 1
    z[3] = (int)c
    c >>= 32
    if (c != 0)        {
            Nat.decAt(7, z, 4) {
    }
    }

}