// Nat384.cj — 自动翻译
// 源: org.bouncycastle.math.raw.Nat384
// 模块: bouncycastle::math::raw

class Nat384 {

    static public func mul(x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>) {
    Nat192.mul(x, y, zz)
    Nat192.mul(x, 6, y, 6, zz, 12)
    let c18: Int64 = Nat192.addToEachOther(zz, 6, zz, 12)
    let c12: Int64 = c18 + Nat192.addTo(zz, 0, zz, 6, 0)
    c18 += Nat192.addTo(zz, 18, zz, 12, c12)
    let dx: Array<Int64> = Nat192.create(), dy = Nat192.create()
    let neg: Bool = Nat192.diff(x, 6, x, 0, dx, 0) != Nat192.diff(y, 6, y, 0, dy, 0)
    let tt: Array<Int64> = Nat192.createExt()
    Nat192.mul(dx, dy, tt)
    (if(c18 += neg) { Nat.addTo(12, tt, 0, zz, 6) } else { Nat.subFrom(12, tt, 0, zz, 6) })
    Nat.addWordAt(24, c18, zz, 18)
    }

    static public func square(x: Array<Int64>, zz: Array<Int64>) {
    Nat192.square(x, zz)
    Nat192.square(x, 6, zz, 12)
    let c18: Int64 = Nat192.addToEachOther(zz, 6, zz, 12)
    let c12: Int64 = c18 + Nat192.addTo(zz, 0, zz, 6, 0)
    c18 += Nat192.addTo(zz, 18, zz, 12, c12)
    let dx: Array<Int64> = Nat192.create()
    Nat192.diff(x, 6, x, 0, dx, 0)
    let tt: Array<Int64> = Nat192.createExt()
    Nat192.square(dx, tt)
    c18 += Nat.subFrom(12, tt, 0, zz, 6)
    Nat.addWordAt(24, c18, zz, 18)
    }

}