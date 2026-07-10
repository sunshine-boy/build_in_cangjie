// SecP384R1Field.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP384R1Field
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::raw::Mod
use bouncycastle::math::raw::Nat
use bouncycastle::math::raw::Nat384
use bouncycastle::util::Pack
use std::math
use std::security

class SecP384R1Field {

    static public func add(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat.append(12, x, y, z)
    if (c != 0 || (z[11] == P11 && Nat.gte(12, z, P)))        {
            addPInvTo(z) {
    }
    }

    static public func addExt(xx: Array<Int64>, yy: Array<Int64>, zz: Array<Int64>) {
    let c: Int64 = Nat.append(24, xx, yy, zz)
    if (c != 0 || (zz[23] == PExt23 && Nat.gte(24, zz, PExt)))        {
            if (Nat.addTo(PExtInv.size, PExtInv, zz) != 0)
            {
                Nat.incAt(24, zz, PExtInv.size) {
        ;
            }
    }
    }

    static public func addOne(x: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat.inc(12, x, z)
    if (c != 0 || (z[11] == P11 && Nat.gte(12, z, P)))        {
            addPInvTo(z) {
    }
    }

    static public func fromBigInteger(x: BigInt): Array<Int64> {
    let z: Array<Int64> = Nat.fromBigInteger(384, x)
    if (z[11] == P11 && Nat.gte(12, z, P))        {
            Nat.subFrom(12, P, z) {
    }
    return z
    }

    static public func half(x: Array<Int64>, z: Array<Int64>) {
    if ((x[0] & 1) == 0)        {
            Nat.shiftDownBit(12, x, 0, z) {
    }
    else        {
            int c = Nat.append(12, x, P, z);
            Nat.shiftDownBit(12, z, c);
        }
    }

    static public func inv(x: Array<Int64>, z: Array<Int64>) {
    Mod.checkedModOddInverse(P, x, z)
    }

    static public func isZero(x: Array<Int64>): Int64 {
    return Nat.equalToZero(12, x)
    }

    static public func multiply(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat.create(24)
    Nat384.mul(x, y, tt)
    reduce(tt, z)
    }

    static public func negate(x: Array<Int64>, z: Array<Int64>) {
    if (0 != isZero(x))        {
            Nat.sub(12, P, P, z) {
    }
    else        {
            Nat.sub(12, P, x, z);
        }
    }

    static public func random(r: SecureRandom, z: Array<Int64>) {
    let bb: Array<Int8> = Array<Int8>(12 * 4)
    while (true) {
        r.nextBytes(bb)
        Pack.littleEndianToInt(bb, 0, z, 0, 12)
        if (!(0 == Nat.lessThan(12, z, P))) {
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
    let xx16: Int64 = xx[16] & M, xx17 = xx[17] & M, xx18 = xx[18] & M, xx19 = xx[19] & M
    let xx20: Int64 = xx[20] & M, xx21 = xx[21] & M, xx22 = xx[22] & M, xx23 = xx[23] & M
    final long n = 1
    let t0: Int64 = (xx[12] & M) + xx20 - n
    let t1: Int64 = (xx[13] & M) + xx22
    let t2: Int64 = (xx[14] & M) + xx22 + xx23
    let t3: Int64 = (xx[15] & M) + xx23
    let t4: Int64 = xx17 + xx21
    let t5: Int64 = xx21 - xx23
    let t6: Int64 = xx22 - xx23
    let t7: Int64 = t0 + t5
    let cc: Int64 = 0
    cc += (xx[0] & M) + t7
    z[0] = (int)cc
    cc >>= 32
    cc += (xx[1] & M) + xx23 - t0 + t1
    z[1] = (int)cc
    cc >>= 32
    cc += (xx[2] & M) - xx21 - t1 + t2
    z[2] = (int)cc
    cc >>= 32
    cc += (xx[3] & M) - t2 + t3 + t7
    z[3] = (int)cc
    cc >>= 32
    cc += (xx[4] & M) + xx16 + xx21 + t1 - t3 + t7
    z[4] = (int)cc
    cc >>= 32
    cc += (xx[5] & M) - xx16 + t1 + t2 + t4
    z[5] = (int)cc
    cc >>= 32
    cc += (xx[6] & M) + xx18 - xx17 + t2 + t3
    z[6] = (int)cc
    cc >>= 32
    cc += (xx[7] & M) + xx16 + xx19 - xx18 + t3
    z[7] = (int)cc
    cc >>= 32
    cc += (xx[8] & M) + xx16 + xx17 + xx20 - xx19
    z[8] = (int)cc
    cc >>= 32
    cc += (xx[9] & M) + xx18 - xx20 + t4
    z[9] = (int)cc
    cc >>= 32
    cc += (xx[10] & M) + xx18 + xx19 - t5 + t6
    z[10] = (int)cc
    cc >>= 32
    cc += (xx[11] & M) + xx19 + xx20 - t6
    z[11] = (int)cc
    cc >>= 32
    cc += n
    //        assert cc >= 0;
    reduce32((int)cc, z)
    }

    static public func reduce32(x: Int64, z: Array<Int64>) {
    let cc: Int64 = 0
    if (x != 0)        {
            long xx12 = x & M;

            cc += (z[0] & M) + xx12;
            z[0] = (int)cc;
            cc >>= 32;
            cc += (z[1] & M) - xx12;
            z[1] = (int)cc;
            cc >>= 32;
            if (cc != 0)
            {
                cc += (z[2] & M);
                z[2] = (int)cc;
                cc >>= 32;
            }
            cc += (z[3] & M) + xx12;
            z[3] = (int)cc;
            cc >>= 32;
            cc += (z[4] & M) + xx12;
            z[4] = (int) {
        cc;
            cc >>= 32;

//            assert cc == 0 || cc == 1
    }
    if ((cc != 0 && Nat.incAt(12, z, 5) != 0)            || (z[11] == P11 && Nat.gte(12, z, P)))        {
            addPInvTo(z) {
    }
    }

    static public func square(x: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat.create(24)
    Nat384.square(x, tt)
    reduce(tt, z)
    }

    static public func squareN(x: Array<Int64>, n: Int64, z: Array<Int64>) {
    //        assert n > 0;
    let tt: Array<Int64> = Nat.create(24)
    Nat384.square(x, tt)
    reduce(tt, z)
    while (--n > 0)        {
            Nat384.square(z, tt);
            reduce(tt, z) {
    }
    }

    static public func subtract(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat.sub(12, x, y, z)
    if (c != 0)        {
            subPInvFrom(z) {
    }
    }

    static public func subtractExt(xx: Array<Int64>, yy: Array<Int64>, zz: Array<Int64>) {
    let c: Int64 = Nat.sub(24, xx, yy, zz)
    if (c != 0)        {
            if (Nat.subFrom(PExtInv.size, PExtInv, zz) != 0)
            {
                Nat.decAt(24, zz, PExtInv.size) {
        ;
            }
    }
    }

    static public func twice(x: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat.shiftUpBit(12, x, 0, z)
    if (c != 0 || (z[11] == P11 && Nat.gte(12, z, P)))        {
            addPInvTo(z) {
    }
    }

    static public func addPInvTo(z: Array<Int64>) {
    let c: Int64 = (z[0] & M) + 1
    z[0] = (int)c
    c >>= 32
    c += (z[1] & M) - 1
    z[1] = (int)c
    c >>= 32
    if (c != 0)        {
            c += (z[2] & M);
            z[2] = (int) {
        c;
            c >>= 32
    }
    c += (z[3] & M) + 1
    z[3] = (int)c
    c >>= 32
    c += (z[4] & M) + 1
    z[4] = (int)c
    c >>= 32
    if (c != 0)        {
            Nat.incAt(12, z, 5) {
    }
    }

    static public func subPInvFrom(z: Array<Int64>) {
    let c: Int64 = (z[0] & M) - 1
    z[0] = (int)c
    c >>= 32
    c += (z[1] & M) + 1
    z[1] = (int)c
    c >>= 32
    if (c != 0)        {
            c += (z[2] & M);
            z[2] = (int) {
        c;
            c >>= 32
    }
    c += (z[3] & M) - 1
    z[3] = (int)c
    c >>= 32
    c += (z[4] & M) - 1
    z[4] = (int)c
    c >>= 32
    if (c != 0)        {
            Nat.decAt(12, z, 5) {
    }
    }

}