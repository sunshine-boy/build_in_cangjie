// Nat448.cj — 自动翻译
// 源: org.bouncycastle.math.raw.Nat448
// 模块: bouncycastle::math::raw

use bouncycastle::util::Pack
use std::math

class Nat448 {

    static public func copy64(x: Array<Int64>, z: Array<Int64>) {
    z[0] = x[0]
    z[1] = x[1]
    z[2] = x[2]
    z[3] = x[3]
    z[4] = x[4]
    z[5] = x[5]
    z[6] = x[6]
    }

    static public func create64(): Array<Int64> {
    return Array<Int64>(7)
    }

    static public func createExt64(): Array<Int64> {
    return Array<Int64>(14)
    }

    static public func eq64(x: Array<Int64>, y: Array<Int64>): Bool {
    var i = 6
    while (i >= 0) {
        if (x[i] != y[i]) {
            return false
        }
        --i
    }
    return true
    }

    static public func fromBigInteger64(x: BigInt): Array<Int64> {
    if (x.sign() < 0 || x.bitLength() > 448)        {
            throw new IllegalArgumentException() {
    }
    let z: Array<Int64> = create64()
    // NOTE: Use a fixed number of loop iterations
    terations        for (int i = 0; i < 7; ++i)        {
            z[i] = x.longValue();
            x = x.shiftRight(64);
        }
    return z
    }

    static public func isOne64(x: Array<Int64>): Bool {
    if (x[0] != 1L) {
        return false
    }
    for (i in 0..7) {
        if (x[i] != 0L) {
            return false
        }
    }
    return true
    }

    static public func isZero64(x: Array<Int64>): Bool {
    for (i in 0..7) {
        if (x[i] != 0L) {
            return false
        }
    }
    return true
    }

    static public func mul(x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>) {
    Nat224.mul(x, y, zz)
    Nat224.mul(x, 7, y, 7, zz, 14)
    let c21: Int64 = Nat224.addToEachOther(zz, 7, zz, 14)
    let c14: Int64 = c21 + Nat224.addTo(zz, 0, zz, 7, 0)
    c21 += Nat224.addTo(zz, 21, zz, 14, c14)
    let dx: Array<Int64> = Nat224.create(), dy = Nat224.create()
    let neg: Bool = Nat224.diff(x, 7, x, 0, dx, 0) != Nat224.diff(y, 7, y, 0, dy, 0)
    let tt: Array<Int64> = Nat224.createExt()
    Nat224.mul(dx, dy, tt)
    (if(c21 += neg) { Nat.addTo(14, tt, 0, zz, 7) } else { Nat.subFrom(14, tt, 0, zz, 7) })
    Nat.addWordAt(28, c21, zz, 21)
    }

    static public func square(x: Array<Int64>, zz: Array<Int64>) {
    Nat224.square(x, zz)
    Nat224.square(x, 7, zz, 14)
    let c21: Int64 = Nat224.addToEachOther(zz, 7, zz, 14)
    let c14: Int64 = c21 + Nat224.addTo(zz, 0, zz, 7, 0)
    c21 += Nat224.addTo(zz, 21, zz, 14, c14)
    let dx: Array<Int64> = Nat224.create()
    Nat224.diff(x, 7, x, 0, dx, 0)
    let tt: Array<Int64> = Nat224.createExt()
    Nat224.square(dx, tt)
    c21 += Nat.subFrom(14, tt, 0, zz, 7)
    Nat.addWordAt(28, c21, zz, 21)
    }

    static public func toBigInteger64(x: Array<Int64>): BigInt {
    let bs: Array<Int8> = Array<Int8>(56)
    for (i in 0..7) {
        let x_i: Int64 = x[i]
        if (x_i != 0L)            {
                Pack.longToBigEndian(x_i, bs, (6 - i) << 3) {
        }
    }
    return BigInt(1, bs)
    }

}