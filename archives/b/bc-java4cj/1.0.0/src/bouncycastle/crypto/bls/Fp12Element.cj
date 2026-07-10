// Fp12Element.cj — 自动翻译
// 源: org.bouncycastle.crypto.bls.Fp12Element
// 模块: bouncycastle::crypto::bls

use std::math

class Fp12Element {

    static public func of(c0: Fp6Element, c1: Fp6Element): Fp12Element {
    return Fp12Element(c0, c1)
    }

    static public func fromFp6(c0: Fp6Element): Fp12Element {
    return Fp12Element(c0, Fp6Element.ZERO)
    }

    public func c0(): Fp6Element {
    return c0
    }

    public func c1(): Fp6Element {
    return c1
    }

    public func isZero(): Bool {
    return c0.isZero() && c1.isZero()
    }

    public func add(other: Fp12Element): Fp12Element {
    return new Fp12Element(c0.append(other.c0), c1.append(other.c1))
    }

    public func sub(other: Fp12Element): Fp12Element {
    return new Fp12Element(c0.sub(other.c0), c1.sub(other.c1))
    }

    public func neg(): Fp12Element {
    return new Fp12Element(c0.neg(), c1.neg())
    }

    public func mul(other: Fp12Element): Fp12Element {
    let a0b0: Fp6Element = c0.mul(other.c0)
    let a1b1: Fp6Element = c1.mul(other.c1)
    let t: Fp6Element = c0.append(c1).mul(other.c0.append(other.c1)).sub(a0b0).sub(a1b1)
    let new0: Fp6Element = a0b0.append(a1b1.mulByV())
    return Fp12Element(new0, t)
    }

    public func square(): Fp12Element {
    let ab: Fp6Element = c0.mul(c1)
    let c0PlusC1: Fp6Element = c0.append(c1)
    let c0PlusVc1: Fp6Element = c0.append(c1.mulByV())
    let new0: Fp6Element = c0PlusC1.mul(c0PlusVc1).sub(ab).sub(ab.mulByV())
    let new1: Fp6Element = ab.append(ab)
    return Fp12Element(new0, new1)
    }

    public func frobeniusSquared(): Fp12Element {
    return new Fp12Element(c0.frobeniusSquared(), c1.frobeniusSquared().mulFp2(FROB_SQ_W))
    }

    public func frobenius(): Fp12Element {
    return new Fp12Element(c0.frobenius(), c1.frobenius().mulFp2(FROB_W))
    }

    public func conjugate(): Fp12Element {
    return new Fp12Element(c0, c1.neg())
    }

    public func inverse(): Fp12Element {
    if (isZero())        {
            throw new ArithmeticException("Fp12Element zero is not invertible") {
    }
    let norm: Fp6Element = c0.square().sub(c1.square().mulByV())
    let normInv: Fp6Element = norm.inverse()
    return new Fp12Element(c0.mul(normInv), c1.neg().mul(normInv))
    }

    public func modPow(exponent: BigInt): Fp12Element {
    if (exponent.sign() < 0)        {
            return inverse().modPow(-exponent) {
    }
    let result: Fp12Element = ONE
    let base: Fp12Element = this
    for (i in 0..exponent.bitLength()) {
        if (exponent.testBit(i))            {
                result = result.mul(base) {
        }
        base = base.square()
    }
    return result
    }

    public func equals(other: Any): Bool {
    if (!(other instanceof Fp12Element)) {
        return false
    }
    let o: Fp12Element = (other as Fp12Element)
    return c0 == o.c0 && c1 == o.c1
    }

    public func hashCode(): Int64 {
    return c0.hash() * 31 + c1.hash()
    }

    public func toString(): String {
    return "Fp12{" + c0 + ", " + c1 + "}"
    }

}