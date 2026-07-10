// Fp2.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.Fp2
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class are {

    public func copy(): Fp2 {
    return Fp2(re, im)
    }

    static public func zero(): Fp2 {
    return Fp2()
    }

    static public func one(): Fp2 {
    let out: Fp2 = Fp2()
    Fp.setOne(out.re)
    return out
    }

    static public func setZero(x: Fp2) {
    Fp.setZero(x.re)
    Fp.setZero(x.im)
    }

    static public func setOne(x: Fp2) {
    Fp.setOne(x.re)
    Fp.setZero(x.im)
    }

    static public func setSmall(x: Fp2, val: Int64) {
    Fp.setSmall(x.re, val)
    Fp.setZero(x.im)
    }

    static public func cswap(a: Fp2, b: Fp2, ctl: Int64) {
    Fp.cswap(a.re, b.re, ctl)
    Fp.cswap(a.im, b.im, ctl)
    }

    static public func select(d: Fp2, a0: Fp2, a1: Fp2, ctl: Int64) {
    Fp.select(d.re, a0.re, a1.re, ctl)
    Fp.select(d.im, a0.im, a1.im, ctl)
    }

    static public func isZero(a: Fp2): Int64 {
    return Fp.isZero(a.re) & Fp.isZero(a.im)
    }

    static public func isEqual(a: Fp2, b: Fp2): Int64 {
    return Fp.isEqual(a.re, b.re) & Fp.isEqual(a.im, b.im)
    }

    static public func isOne(a: Fp2): Int64 {
    return (if((a.re.v == BigInteger.ONE && a.im.v.sign() == 0)) { 0xFFFFFFFF } else { 0 })
    }

}