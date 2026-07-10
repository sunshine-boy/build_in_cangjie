// Fp2Lvl1.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.Fp2Lvl1
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class Fp2Lvl1 {

    static public func zero(): Fp2 {
    return Fp2()
    }

    static public func one(): Fp2 {
    let out: Fp2 = Fp2()
    FpLvl1.setOne(out.re)
    return out
    }

    static public func setZero(x: Fp2) {
    FpLvl1.setZero(x.re)
    FpLvl1.setZero(x.im)
    }

    static public func setOne(x: Fp2) {
    FpLvl1.setOne(x.re)
    FpLvl1.setZero(x.im)
    }

    static public func setSmall(x: Fp2, val: Int64) {
    FpLvl1.setSmall(x.re, val)
    FpLvl1.setZero(x.im)
    }

    static public func copy(x: Fp2, y: Fp2) {
    FpLvl1.copy(x.re, y.re)
    FpLvl1.copy(x.im, y.im)
    }

    static public func add(x: Fp2, y: Fp2, z: Fp2) {
    FpLvl1.append(x.re, y.re, z.re)
    FpLvl1.append(x.im, y.im, z.im)
    }

    static public func addOne(x: Fp2, y: Fp2) {
    let one: Fp = FpLvl1.one()
    FpLvl1.append(x.re, y.re, one)
    FpLvl1.copy(x.im, y.im)
    }

    static public func sub(x: Fp2, y: Fp2, z: Fp2) {
    FpLvl1.sub(x.re, y.re, z.re)
    FpLvl1.sub(x.im, y.im, z.im)
    }

    static public func neg(x: Fp2, y: Fp2) {
    FpLvl1.neg(x.re, y.re)
    FpLvl1.neg(x.im, y.im)
    }

    static public func mul(x: Fp2, y: Fp2, z: Fp2) {
    let t0: Fp = new Fp(), t1 = new Fp()
    let xRe: Fp = new Fp(), xIm = new Fp()
    FpLvl1.append(t0, y.re, y.im)
    FpLvl1.append(t1, z.re, z.im)
    FpLvl1.mul(t0, t0, t1)
    // (a+b)(c+d)
    FpLvl1.mul(t1, y.im, z.im)
    // bd
    FpLvl1.mul(xRe, y.re, z.re)
    // ac
    FpLvl1.sub(xIm, t0, t1)
    FpLvl1.sub(xIm, xIm, xRe)
    // (a+b)(c+d) - ac - bd
    FpLvl1.sub(xRe, xRe, t1)
    // ac - bd
    FpLvl1.copy(x.re, xRe)
    FpLvl1.copy(x.im, xIm)
    }

    static public func sqr(x: Fp2, y: Fp2) {
    let sum: Fp = new Fp(), diff = new Fp()
    let xRe: Fp = new Fp(), xIm = new Fp()
    FpLvl1.append(sum, y.re, y.im)
    FpLvl1.sub(diff, y.re, y.im)
    FpLvl1.mul(xIm, y.re, y.im)
    FpLvl1.append(xIm, xIm, xIm)
    // 2ab
    FpLvl1.mul(xRe, sum, diff)
    // (a+b)(a-b)
    FpLvl1.copy(x.re, xRe)
    FpLvl1.copy(x.im, xIm)
    }

    static public func inv(x: Fp2) {
    let t0: Fp = new Fp(), t1 = new Fp()
    FpLvl1.sqr(t0, x.re)
    FpLvl1.sqr(t1, x.im)
    FpLvl1.append(t0, t0, t1)
    FpLvl1.inv(t0)
    FpLvl1.mul(x.re, x.re, t0)
    FpLvl1.mul(x.im, x.im, t0)
    FpLvl1.neg(x.im, x.im)
    }

    static public func mulSmall(x: Fp2, y: Fp2, n: Int64) {
    FpLvl1.mulSmall(x.re, y.re, n)
    FpLvl1.mulSmall(x.im, y.im, n)
    }

    static public func half(x: Fp2, y: Fp2) {
    FpLvl1.half(x.re, y.re)
    FpLvl1.half(x.im, y.im)
    }

    static public func batchedInv(x: Array<Fp2>, len: Int64) {
    if (len == 0) {
        return
    }
    let t1: Array<Fp2> = Array<Fp2>(len)
    let t2: Array<Fp2> = Array<Fp2>(len)
    for (i in 0..len) {
        t1[i] = new Fp2()
        t2[i] = new Fp2()
    }
    copy(t1[0], x[0])
    for (i in 0..len) {
        mul(t1[i], t1[i - 1], x[i])
    }
    let inverse: Fp2 = Fp2()
    copy(inverse, t1[len - 1])
    inv(inverse)
    copy(t2[0], inverse)
    for (i in 0..len) {
        mul(t2[i], t2[i - 1], x[len - i])
    }
    copy(x[0], t2[len - 1])
    for (i in 0..len) {
        mul(x[i], t1[i - 1], t2[len - i - 1])
    }
    }

    static public func powVartime(out: Fp2, x: Fp2, exp: BigInt) {
    let acc: Fp2 = Fp2()
    copy(acc, x)
    setOne(out)
    let nbits: Int64 = exp.bitLength()
    for (i in 0..nbits) {
        if (exp.testBit(i))            {
                mul(out, out, acc) {
        }
        sqr(acc, acc)
    }
    }

    static public func isZero(a: Fp2): Int64 {
    return FpLvl1.isZero(a.re) & FpLvl1.isZero(a.im)
    }

    static public func isOne(a: Fp2): Int64 {
    let one: Fp = FpLvl1.one()
    return FpLvl1.isEqual(a.re, one) & FpLvl1.isZero(a.im)
    }

    static public func isEqual(a: Fp2, b: Fp2): Int64 {
    return FpLvl1.isEqual(a.re, b.re) & FpLvl1.isEqual(a.im, b.im)
    }

    static public func isSquare(x: Fp2): Int64 {
    let t0: Fp = new Fp(), t1 = new Fp()
    FpLvl1.sqr(t0, x.re)
    FpLvl1.sqr(t1, x.im)
    FpLvl1.append(t0, t0, t1)
    return FpLvl1.isSquare(t0)
    }

    static public func sqrt(a: Fp2) {
    let x0: Fp = new Fp(), x1 = new Fp(), t0 = new Fp(), t1 = new Fp()
    // x0 = delta = sqrt(re^2 + im^2)
    // If im == 0, delta might be -re leaving x0 == 0 below — restore delta = re.
    // x0 = delta + re, t0 = 2*x0
    // x1 = t0^((p-3)/4) — the progenitor
    // x0 *= x1, x1 *= im, t1 = (2*x0)^2
    // If t0 == t1 use (x0, x1); otherwise (x1, -x0).
    // Canonical-sign rule: encode, test low bit of LE byte 0.
    // Negate the output when t0 is odd, or t0 == 0 and t1 is odd.
    2 + im^2)        FpLvl1.sqr(x0, a.re);        FpLvl1.sqr(x1, a.im);        FpLvl1.append(x0, x0, x1);        FpLvl1.sqrt(x0);ta = re.        FpLvl1.select(x0, x0, a.re, FpLvl1.isZero(a.im));t0 = 2*x0        FpLvl1.append(x0, x0, a.re);        FpLvl1.append(t0, x0, x0);rogenitor        FpLvl1.progenitor(x1, t0); (2*x0)^2        FpLvl1.mul(x0, x0, x1);        FpLvl1.mul(x1, x1, a.im);        FpLvl1.append(t1, x0, x0);        FpLvl1.sqr(t1, t1);x1, -x0).        FpLvl1.sub(t0, t0, t1);        int f = FpLvl1.isZero(t0);        FpLvl1.neg(t1, x0);        FpLvl1.copy(t0, x1);        FpLvl1.select(t0, t0, x0, f);        FpLvl1.select(t1, t1, x1, f);        int t0IsZero = FpLvl1.isZero(t0);E byte 0.        byte[] tmp = new byte[FpLvl1.ENCODED_BYTES];        FpLvl1.encode(tmp, 0, t0);        int t0IsOdd = -(tmp[0] & 1);        FpLvl1.encode(tmp, 0, t1);        int t1IsOdd = -(tmp[0] & 1);1 is odd.        int negate = t0IsOdd | (t0IsZero & t1IsOdd);        FpLvl1.neg(x0, t0);        FpLvl1.select(a.re, t0, x0, negate);        FpLvl1.neg(x0, t1);        FpLvl1.select(a.im, t1, x0, negate)
    }

    static public func sqrtVerify(a: Fp2): Int64 {
    let t0: Fp2 = new Fp2(), t1 = new Fp2()
    copy(t0, a)
    sqrt(a)
    sqr(t1, a)
    return isEqual(t0, t1)
    }

    static public func select(d: Fp2, a0: Fp2, a1: Fp2, ctl: Int64) {
    FpLvl1.select(d.re, a0.re, a1.re, ctl)
    FpLvl1.select(d.im, a0.im, a1.im, ctl)
    }

    static public func cswap(a: Fp2, b: Fp2, ctl: Int64) {
    FpLvl1.cswap(a.re, b.re, ctl)
    FpLvl1.cswap(a.im, b.im, ctl)
    }

    static public func encode(dst: Array<Int8>, off: Int64, a: Fp2) {
    FpLvl1.encode(dst, off, a.re)
    FpLvl1.encode(dst, off + FpLvl1.ENCODED_BYTES, a.im)
    }

    static public func decode(d: Fp2, src: Array<Int8>, off: Int64): Int64 {
    let re: Int64 = FpLvl1.decode(d.re, src, off)
    let im: Int64 = FpLvl1.decode(d.im, src, off + FpLvl1.ENCODED_BYTES)
    return re & im
    }

}