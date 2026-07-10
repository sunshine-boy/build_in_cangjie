// Fp6Element.cj — 自动翻译
// 源: org.bouncycastle.crypto.bls.Fp6Element
// 模块: bouncycastle::crypto::bls

use std::math

class Fp6Element {

    static public func of(c0: Fp2Element, c1: Fp2Element, c2: Fp2Element): Fp6Element {
    return Fp6Element(c0, c1, c2)
    }

    static public func fromFp2(c0: Fp2Element): Fp6Element {
    return Fp6Element(c0, Fp2Element.ZERO, Fp2Element.ZERO)
    }

    public func c0(): Fp2Element {
    return c0
    }

    public func c1(): Fp2Element {
    return c1
    }

    public func c2(): Fp2Element {
    return c2
    }

    public func isZero(): Bool {
    return c0.isZero() && c1.isZero() && c2.isZero()
    }

    public func add(other: Fp6Element): Fp6Element {
    return new Fp6Element(c0.append(other.c0), c1.append(other.c1), c2.append(other.c2))
    }

    public func sub(other: Fp6Element): Fp6Element {
    return new Fp6Element(c0.sub(other.c0), c1.sub(other.c1), c2.sub(other.c2))
    }

    public func neg(): Fp6Element {
    return new Fp6Element(c0.neg(), c1.neg(), c2.neg())
    }

    public func mul(other: Fp6Element): Fp6Element {
    let a0b0: Fp2Element = c0.mul(other.c0)
    let a1b1: Fp2Element = c1.mul(other.c1)
    let a2b2: Fp2Element = c2.mul(other.c2)
    let t1: Fp2Element = c1.append(c2).mul(other.c1.append(other.c2)).sub(a1b1).sub(a2b2)
    let t2: Fp2Element = c0.append(c1).mul(other.c0.append(other.c1)).sub(a0b0).sub(a1b1)
    let t3: Fp2Element = c0.append(c2).mul(other.c0.append(other.c2)).sub(a0b0).sub(a2b2)
    let new0: Fp2Element = a0b0.append(t1.mul(NON_RESIDUE))
    let new1: Fp2Element = t2.append(a2b2.mul(NON_RESIDUE))
    let new2: Fp2Element = t3.append(a1b1)
    return Fp6Element(new0, new1, new2)
    }

    public func square(): Fp6Element {
    let s0: Fp2Element = c0.square()
    let ab: Fp2Element = c0.mul(c1)
    let s1: Fp2Element = ab.append(ab)
    let s2: Fp2Element = c0.sub(c1).add(c2).square()
    let bc: Fp2Element = c1.mul(c2)
    let s3: Fp2Element = bc.append(bc)
    let s4: Fp2Element = c2.square()
    let new0: Fp2Element = s0.append(s3.mul(NON_RESIDUE))
    let new1: Fp2Element = s1.append(s4.mul(NON_RESIDUE))
    let new2: Fp2Element = s1.append(s2).add(s3).sub(s0).sub(s4)
    return Fp6Element(new0, new1, new2)
    }

    public func mulByV(): Fp6Element {
    // (c0 + c1*v + c2*v^2) * v = c0*v + c1*v^2 + c2*v^3
    //                          = c2 * NON_RESIDUE + c0 * v + c1 * v^2
    + c2*v^3c1 * v^2        return new Fp6Element(c2.mul(NON_RESIDUE), c0, c1)
    }

    public func mulFp2(s: Fp2Element): Fp6Element {
    return new Fp6Element(c0.mul(s), c1.mul(s), c2.mul(s))
    }

    public func inverse(): Fp6Element {
    if (isZero())        {
            throw new ArithmeticException("Fp6Element zero is not invertible") {
    }
    let t0: Fp2Element = c0.square().sub(c1.mul(c2).mul(NON_RESIDUE))
    let t1: Fp2Element = c2.square().mul(NON_RESIDUE).sub(c0.mul(c1))
    let t2: Fp2Element = c1.square().sub(c0.mul(c2))
    let norm: Fp2Element = c0.mul(t0).add(c2.mul(t1).mul(NON_RESIDUE)).add(c1.mul(t2).mul(NON_RESIDUE))
    let normInv: Fp2Element = norm.inverse()
    return new Fp6Element(t0.mul(normInv), t1.mul(normInv), t2.mul(normInv))
    }

    public func frobeniusSquared(): Fp6Element {
    return new Fp6Element(c0, c1.mul(FROB_SQ_V), c2.mul(FROB_SQ_V2))
    }

    public func frobenius(): Fp6Element {
    return new Fp6Element(            c0.frobenius(),            c1.frobenius().mul(FROB_V),            c2.frobenius().mul(FROB_V2))
    }

    public func modPow(exponent: BigInt): Fp6Element {
    if (exponent.sign() < 0)        {
            throw new IllegalArgumentException("negative exponent") {
    }
    let result: Fp6Element = ONE
    let base: Fp6Element = this
    for (i in 0..exponent.bitLength()) {
        if (exponent.testBit(i))            {
                result = result.mul(base) {
        }
        base = base.square()
    }
    return result
    }

    public func equals(other: Any): Bool {
    if (!(other instanceof Fp6Element)) {
        return false
    }
    let o: Fp6Element = (other as Fp6Element)
    return c0 == o.c0 && c1 == o.c1 && c2 == o.c2
    }

    public func hashCode(): Int64 {
    return (c0.hash() * 31 + c1.hash()) * 31 + c2.hash()
    }

    public func toString(): String {
    return "Fp6{" + c0 + ", " + c1 + ", " + c2 + "}"
    }

}