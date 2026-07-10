// Nat512.cj — 自动翻译
// 源: org.bouncycastle.math.raw.Nat512
// 模块: bouncycastle::math::raw

class Nat512 {

    static public func mul(x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>) {
    Nat256.mul(x, y, zz)
    Nat256.mul(x, 8, y, 8, zz, 16)
    let c24: Int64 = Nat256.addToEachOther(zz, 8, zz, 16)
    let c16: Int64 = c24 + Nat256.addTo(zz, 0, zz, 8, 0)
    c24 += Nat256.addTo(zz, 24, zz, 16, c16)
    let dx: Array<Int64> = Nat256.create(), dy = Nat256.create()
    let neg: Bool = Nat256.diff(x, 8, x, 0, dx, 0) != Nat256.diff(y, 8, y, 0, dy, 0)
    let tt: Array<Int64> = Nat256.createExt()
    Nat256.mul(dx, dy, tt)
    (if(c24 += neg) { Nat.addTo(16, tt, 0, zz, 8) } else { Nat.subFrom(16, tt, 0, zz, 8) })
    Nat.addWordAt(32, c24, zz, 24)
    }

    static public func square(x: Array<Int64>, zz: Array<Int64>) {
    Nat256.square(x, zz)
    Nat256.square(x, 8, zz, 16)
    let c24: Int64 = Nat256.addToEachOther(zz, 8, zz, 16)
    let c16: Int64 = c24 + Nat256.addTo(zz, 0, zz, 8, 0)
    c24 += Nat256.addTo(zz, 24, zz, 16, c16)
    let dx: Array<Int64> = Nat256.create()
    Nat256.diff(x, 8, x, 0, dx, 0)
    let tt: Array<Int64> = Nat256.createExt()
    Nat256.square(dx, tt)
    c24 += Nat.subFrom(16, tt, 0, zz, 8)
    Nat.addWordAt(32, c24, zz, 24)
    }

}