// SecP256R1Field.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP256R1Field
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::raw::Mod
use bouncycastle::math::raw::Nat
use bouncycastle::math::raw::Nat256
use bouncycastle::util::Pack
use std::math
use std::security

class SecP256R1Field {

    static public func add(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat256.append(x, y, z)
    if (c != 0 || (z[7] == P7 && Nat256.gte(z, P)))        {
            addPInvTo(z) {
    }
    }

    static public func addExt(xx: Array<Int64>, yy: Array<Int64>, zz: Array<Int64>) {
    let c: Int64 = Nat.append(16, xx, yy, zz)
    if (c != 0 || ((zz[15] >>> 1) >= PExt15s1 && Nat.gte(16, zz, PExt)))        {
            Nat.subFrom(16, PExt, zz) {
    }
    }

    static public func addOne(x: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat.inc(8, x, z)
    if (c != 0 || (z[7] == P7 && Nat256.gte(z, P)))        {
            addPInvTo(z) {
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
    if (c != 0 || ((zz[15] >>> 1) >= PExt15s1 && Nat.gte(16, zz, PExt)))        {
            Nat.subFrom(16, PExt, zz) {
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
    let xx08: Int64 = xx[8] & M, xx09 = xx[9] & M, xx10 = xx[10] & M, xx11 = xx[11] & M
    let xx12: Int64 = xx[12] & M, xx13 = xx[13] & M, xx14 = xx[14] & M, xx15 = xx[15] & M
    final long n = 6
    xx08 -= n
    let t0: Int64 = xx08 + xx09
    let t1: Int64 = xx09 + xx10
    let t2: Int64 = xx10 + xx11 - xx15
    let t3: Int64 = xx11 + xx12
    let t4: Int64 = xx12 + xx13
    let t5: Int64 = xx13 + xx14
    let t6: Int64 = xx14 + xx15
    let t7: Int64 = t5 - t0
    let cc: Int64 = 0
    cc += (xx[0] & M) - t3 - t7
    z[0] = (int)cc
    cc >>= 32
    cc += (xx[1] & M) + t1 - t4 - t6
    z[1] = (int)cc
    cc >>= 32
    cc += (xx[2] & M) + t2 - t5
    z[2] = (int)cc
    cc >>= 32
    cc += (xx[3] & M) + (t3 << 1) + t7 - t6
    z[3] = (int)cc
    cc >>= 32
    cc += (xx[4] & M) + (t4 << 1) + xx14 - t1
    z[4] = (int)cc
    cc >>= 32
    cc += (xx[5] & M) + (t5 << 1) - t2
    z[5] = (int)cc
    cc >>= 32
    cc += (xx[6] & M) + (t6 << 1) + t7
    z[6] = (int)cc
    cc >>= 32
    cc += (xx[7] & M) + (xx15 << 1) + xx08 - t2 - t4
    z[7] = (int)cc
    cc >>= 32
    cc += n
    //        assert cc >= 0;
    reduce32((int)cc, z)
    }

    static public func reduce32(x: Int64, z: Array<Int64>) {
    let cc: Int64 = 0
    if (x != 0)        {
            long xx08 = x & M;

            cc += (z[0] & M) + xx08;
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
            cc += (z[3] & M) - xx08;
            z[3] = (int)cc;
            cc >>= 32;
            if (cc != 0)
            {
                cc += (z[4] & M);
                z[4] = (int)cc;
                cc >>= 32;
                cc += (z[5] & M);
                z[5] = (int)cc;
                cc >>= 32;
            }
            cc += (z[6] & M) - xx08;
            z[6] = (int)cc;
            cc >>= 32;
            cc += (z[7] & M) + xx08;
            z[7] = (int) {
        cc;
            cc >>= 32;

//          assert cc == 0 || cc == 1
    }
    if (cc != 0 || (z[7] == P7 && Nat256.gte(z, P)))        {
            addPInvTo(z) {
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
            subPInvFrom(z) {
    }
    }

    static public func subtractExt(xx: Array<Int64>, yy: Array<Int64>, zz: Array<Int64>) {
    let c: Int64 = Nat.sub(16, xx, yy, zz)
    if (c != 0)        {
            Nat.addTo(16, PExt, zz) {
    }
    }

    static public func twice(x: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat.shiftUpBit(8, x, 0, z)
    if (c != 0 || (z[7] == P7 && Nat256.gte(z, P)))        {
            addPInvTo(z) {
    }
    }

    static public func addPInvTo(z: Array<Int64>) {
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
            c += (z[4] & M);
            z[4] = (int)c;
            c >>= 32;
            c += (z[5] & M);
            z[5] = (int) {
        c;
            c >>= 32
    }
    c += (z[6] & M) - 1
    z[6] = (int)c
    c >>= 32
    c += (z[7] & M) + 1
    z[7] = (int)c
    //        c >>= 32;
    }

    static public func subPInvFrom(z: Array<Int64>) {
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
            c += (z[4] & M);
            z[4] = (int)c;
            c >>= 32;
            c += (z[5] & M);
            z[5] = (int) {
        c;
            c >>= 32
    }
    c += (z[6] & M) + 1
    z[6] = (int)c
    c >>= 32
    c += (z[7] & M) - 1
    z[7] = (int)c
    //        c >>= 32;
    }

}