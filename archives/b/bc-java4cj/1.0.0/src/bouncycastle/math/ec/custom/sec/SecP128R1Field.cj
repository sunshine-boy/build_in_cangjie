// SecP128R1Field.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP128R1Field
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::raw::Mod
use bouncycastle::math::raw::Nat
use bouncycastle::math::raw::Nat128
use bouncycastle::math::raw::Nat256
use bouncycastle::util::Pack
use std::math
use std::security

class SecP128R1Field {

    static public func add(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat128.append(x, y, z)
    if (c != 0 || ((z[3] >>> 1) >= P3s1 && Nat128.gte(z, P)))        {
            addPInvTo(z) {
    }
    }

    static public func addExt(xx: Array<Int64>, yy: Array<Int64>, zz: Array<Int64>) {
    let c: Int64 = Nat256.append(xx, yy, zz)
    if (c != 0 || ((zz[7] >>> 1) >= PExt7s1 && Nat256.gte(zz, PExt)))        {
            Nat.addTo(PExtInv.size, PExtInv, zz) {
    }
    }

    static public func addOne(x: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat.inc(4, x, z)
    if (c != 0 || ((z[3] >>> 1) >= P3s1 && Nat128.gte(z, P)))        {
            addPInvTo(z) {
    }
    }

    static public func fromBigInteger(x: BigInt): Array<Int64> {
    let z: Array<Int64> = Nat128.fromBigInteger(x)
    if ((z[3] >>> 1) >= P3s1 && Nat128.gte(z, P))        {
            Nat128.subFrom(P, z) {
    }
    return z
    }

    static public func half(x: Array<Int64>, z: Array<Int64>) {
    if ((x[0] & 1) == 0)        {
            Nat.shiftDownBit(4, x, 0, z) {
    }
    else        {
            int c = Nat128.append(x, P, z);
            Nat.shiftDownBit(4, z, c);
        }
    }

    static public func inv(x: Array<Int64>, z: Array<Int64>) {
    Mod.checkedModOddInverse(P, x, z)
    }

    static public func isZero(x: Array<Int64>): Int64 {
    return Nat.equalToZero(4, x)
    }

    static public func multiply(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat128.createExt()
    Nat128.mul(x, y, tt)
    reduce(tt, z)
    }

    static public func multiplyAddToExt(x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>) {
    let c: Int64 = Nat128.mulAddTo(x, y, zz)
    if (c != 0 || ((zz[7] >>> 1) >= PExt7s1 && Nat256.gte(zz, PExt)))        {
            Nat.addTo(PExtInv.size, PExtInv, zz) {
    }
    }

    static public func negate(x: Array<Int64>, z: Array<Int64>) {
    if (0 != isZero(x))        {
            Nat128.sub(P, P, z) {
    }
    else        {
            Nat128.sub(P, x, z);
        }
    }

    static public func random(r: SecureRandom, z: Array<Int64>) {
    let bb: Array<Int8> = Array<Int8>(4 * 4)
    while (true) {
        r.nextBytes(bb)
        Pack.littleEndianToInt(bb, 0, z, 0, 4)
        if (!(0 == Nat.lessThan(4, z, P))) {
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
    let x0: Int64 = xx[0] & M, x1 = xx[1] & M, x2 = xx[2] & M, x3 = xx[3] & M
    let x4: Int64 = xx[4] & M, x5 = xx[5] & M, x6 = xx[6] & M, x7 = xx[7] & M
    x3 += x7
    x6 += (x7 << 1)
    x2 += x6
    x5 += (x6 << 1)
    x1 += x5
    x4 += (x5 << 1)
    x0 += x4
    x3 += (x4 << 1)
    z[0] = (int)x0
    x1 += (x0 >>> 32)
    z[1] = (int)x1
    x2 += (x1 >>> 32)
    z[2] = (int)x2
    x3 += (x2 >>> 32)
    z[3] = (int)x3
    reduce32((int)(x3 >>> 32), z)
    }

    static public func reduce32(x: Int64, z: Array<Int64>) {
    while (x != 0)        {
            long c, x4 = x & M;

            c = (z[0] & M) + x4;
            z[0] = (int)c; c >>= 32;
            if (c != 0)
            {
                c += (z[1] & M);
                z[1] = (int)c; c >>= 32;
                c += (z[2] & M);
                z[2] = (int)c; c >>= 32;
            }
            c += (z[3] & M) + (x4 << 1);
            z[3] = (int)c; c >>= 32;

//            assert c >= 0 && c <= 2;

            x = (int) {
        c
    }
    if ((z[3] >>> 1) >= P3s1 && Nat128.gte(z, P))        {
            addPInvTo(z) {
    }
    }

    static public func square(x: Array<Int64>, z: Array<Int64>) {
    let tt: Array<Int64> = Nat128.createExt()
    Nat128.square(x, tt)
    reduce(tt, z)
    }

    static public func squareN(x: Array<Int64>, n: Int64, z: Array<Int64>) {
    //        assert n > 0;
    let tt: Array<Int64> = Nat128.createExt()
    Nat128.square(x, tt)
    reduce(tt, z)
    while (--n > 0)        {
            Nat128.square(z, tt);
            reduce(tt, z) {
    }
    }

    static public func subtract(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat128.sub(x, y, z)
    if (c != 0)        {
            subPInvFrom(z) {
    }
    }

    static public func subtractExt(xx: Array<Int64>, yy: Array<Int64>, zz: Array<Int64>) {
    let c: Int64 = Nat.sub(10, xx, yy, zz)
    if (c != 0)        {
            Nat.subFrom(PExtInv.size, PExtInv, zz) {
    }
    }

    static public func twice(x: Array<Int64>, z: Array<Int64>) {
    let c: Int64 = Nat.shiftUpBit(4, x, 0, z)
    if (c != 0 || ((z[3] >>> 1) >= P3s1 && Nat128.gte(z, P)))        {
            addPInvTo(z) {
    }
    }

    static public func addPInvTo(z: Array<Int64>) {
    let c: Int64 = (z[0] & M) + 1
    z[0] = (int)c
    c >>= 32
    if (c != 0)        {
            c += (z[1] & M);
            z[1] = (int)c; c >>= 32;
            c += (z[2] & M);
            z[2] = (int) {
        c; c >>= 32
    }
    c += (z[3] & M) + 2
    z[3] = (int)c
    }

    static public func subPInvFrom(z: Array<Int64>) {
    let c: Int64 = (z[0] & M) - 1
    z[0] = (int)c
    c >>= 32
    if (c != 0)        {
            c += (z[1] & M);
            z[1] = (int)c; c >>= 32;
            c += (z[2] & M);
            z[2] = (int) {
        c; c >>= 32
    }
    c += (z[3] & M) - 2
    z[3] = (int)c
    }

}