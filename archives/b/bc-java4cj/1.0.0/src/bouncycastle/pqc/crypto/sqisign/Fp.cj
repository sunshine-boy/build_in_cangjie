// Fp.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.Fp
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class Fp {

    public func copy(): Fp {
    return Fp(this.v)
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof Fp)) {
        return false
    }
    return ((Fp)o).v == this.v
    }

    public func hashCode(): Int64 {
    return v.hash()
    }

    static public func zero(): Fp {
    return Fp()
    }

    static public func one(): Fp {
    return Fp(BigInteger.ONE)
    }

    static public func setZero(x: Fp) {
    x.v = BigInteger.ZERO
    }

    static public func setOne(x: Fp) {
    x.v = BigInteger.ONE
    }

    static public func setSmall(x: Fp, val: Int64) {
    x.v = val
    }

    static public func cswap(a: Fp, b: Fp, ctl: Int64) {
    if (ctl != 0) {
        BigInteger t = a.v;
            a.v = b.v;
            b.v = t
    }
    }

    static public func select(d: Fp, a0: Fp, a1: Fp, ctl: Int64) {
    (if(d.v = (ctl == 0)) { a0.v } else { a1.v })
    }

    static public func isZero(a: Fp): Int64 {
    return (if(a.v.sign() == 0) { 0xFFFFFFFF } else { 0 })
    }

    static public func isEqual(a: Fp, b: Fp): Int64 {
    return (if(a.v == b.v) { 0xFFFFFFFF } else { 0 })
    }

}