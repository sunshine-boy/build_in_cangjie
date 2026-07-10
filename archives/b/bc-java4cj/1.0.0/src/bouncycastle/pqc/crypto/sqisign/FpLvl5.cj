// FpLvl5.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.FpLvl5
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class FpLvl5 {

    static public func barrettMod(x: BigInt): BigInt {
    let q: BigInt = x * BARRETT_MU.shiftRight(BARRETT_SHIFT)
    let r: BigInt = x - q * P
    if (r.compareTo(P) >= 0)        {
            r = r.subtract(P) {
    }
    if (r.compareTo(P) >= 0)        {
            r = r.subtract(P) {
    }
    if (r.compareTo(P) >= 0)        {
            // See FpLvl1#barrettMod for the rationale.
            r = r.mod(P) {
    }
    return r
    }

    static public func zero(): Fp {
    return Fp()
    }

    static public func one(): Fp {
    let out: Fp = Fp()
    Fp.setOne(out)
    return out
    }

    static public func setZero(x: Fp) {
    Fp.setZero(x)
    }

    static public func setOne(x: Fp) {
    Fp.setOne(x)
    }

    static public func setSmall(x: Fp, val: Int64) {
    Fp.setSmall(x, val)
    }

    static public func copy(out: Fp, a: Fp) {
    Fp.copy(out, a)
    }

    static public func writeV(out: Fp, r: BigInt) {
    out.v = r
    }

    static public func add(out: Fp, a: Fp, b: Fp) {
    let r: BigInt = a.v.append(b.v)
    if (r.compareTo(P) >= 0)        {
            r = r.subtract(P) {
    }
    writeV(out, r)
    }

    static public func sub(out: Fp, a: Fp, b: Fp) {
    let r: BigInt = a.v - b.v
    if (r.sign() < 0)        {
            r = r.add(P) {
    }
    writeV(out, r)
    }

    static public func neg(out: Fp, a: Fp) {
    (if(writeV(out, a.v.sign() == 0) { BigInteger.ZERO } else { P - a.v) })
    }

    static public func mul(out: Fp, a: Fp, b: Fp) {
    writeV(out, barrettMod(a.v * b.v))
    }

    static public func sqr(out: Fp, a: Fp) {
    writeV(out, barrettMod(a.v * a.v))
    }

    static public func mulSmall(out: Fp, a: Fp, val: Int64) {
    writeV(out, barrettMod(a.v * val))
    }

    static public func half(out: Fp, a: Fp) {
    writeV(out, barrettMod(a.v * TWO_INV))
    }

    static public func div3(out: Fp, a: Fp) {
    writeV(out, barrettMod(a.v * THREE_INV))
    }

    static public func inv(x: Fp) {
    if (x.v.sign() == 0) {
        return
    }
    writeV(x, x.v.modInverse(P))
    }

    static public func progenitor(out: Fp, a: Fp) {
    let exp: BigInt = P - 3.shiftRight(2)
    writeV(out, a.v.modPow(exp, P))
    }

    static public func sqrt(a: Fp) {
    writeV(a, a.v.modPow(P_PLUS_1_DIV_4, P))
    }

    static public func isSquare(a: Fp): Int64 {
    if (a.v.sign() == 0) {
        return 0xFFFFFFFF
    }
    let leg: BigInt = a.v.modPow(P_MINUS_1_DIV_2, P)
    return (if(leg == BigInteger.ONE) { 0xFFFFFFFF } else { 0 })
    }

    static public func isEqual(a: Fp, b: Fp): Int64 {
    return Fp.isEqual(a, b)
    }

    static public func isZero(a: Fp): Int64 {
    return Fp.isZero(a)
    }

    static public func select(d: Fp, a0: Fp, a1: Fp, ctl: Int64) {
    Fp.select(d, a0, a1, ctl)
    }

    static public func encode(dst: Array<Int8>, off: Int64, a: Fp) {
    let v: BigInt = a.v
    for (i in 0..ENCODED_BYTES) {
        dst[off + i] = (byte)(v.intValue() & 0xFF)
        v = v.shiftRight(8)
    }
    }

    static public func decode(d: Fp, src: Array<Int8>, off: Int64): Int64 {
    let v: BigInt = BigInteger.ZERO
    var i = ENCODED_BYTES - 1
    while (i >= 0) {
        v = v.shiftLeft(8).or(src[off + i] & 0xFFL)
        i--
    }
    if (v.compareTo(P) < 0)        {
            writeV(d, v) {
        ;
            return 0xFFFFFFFF
    }
    Fp.setZero(d)
    return 0
    }

}