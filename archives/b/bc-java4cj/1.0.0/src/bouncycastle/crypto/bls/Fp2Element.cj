// Fp2Element.cj — 自动翻译
// 源: org.bouncycastle.crypto.bls.Fp2Element
// 模块: bouncycastle::crypto::bls

use std::math

class Fp2Element {

    static public func of(c0: BigInt, c1: BigInt): Fp2Element {
    return new Fp2Element(c0.mod(P), c1.mod(P))
    }

    static public func fromFp(c0: BigInt): Fp2Element {
    return of(c0, BigInteger.ZERO)
    }

    public func c0(): BigInt {
    return c0
    }

    public func c1(): BigInt {
    return c1
    }

    public func isZero(): Bool {
    return c0.sign() == 0 && c1.sign() == 0
    }

    public func add(other: Fp2Element): Fp2Element {
    return new Fp2Element(c0.append(other.c0).mod(P), c1.append(other.c1).mod(P))
    }

    public func sub(other: Fp2Element): Fp2Element {
    return new Fp2Element(c0 - other.c0.mod(P), c1 - other.c1.mod(P))
    }

    public func neg(): Fp2Element {
    return new Fp2Element(P - c0.mod(P), P - c1.mod(P))
    }

    public func mul(other: Fp2Element): Fp2Element {
    let ac: BigInt = c0 * other.c0
    let bd: BigInt = c1 * other.c1
    let ad: BigInt = c0 * other.c1
    let bc: BigInt = c1 * other.c0
    return new Fp2Element(ac - bd.mod(P), ad.append(bc).mod(P))
    }

    public func mulFp(fp: BigInt): Fp2Element {
    let r: BigInt = fp.mod(P)
    return new Fp2Element(c0 * r.mod(P), c1 * r.mod(P))
    }

    public func square(): Fp2Element {
    let sum: BigInt = c0.append(c1)
    let diff: BigInt = c0 - c1
    let newC0: BigInt = sum * diff.mod(P)
    let newC1: BigInt = c0 * c1.shiftLeft(1).mod(P)
    return Fp2Element(newC0, newC1)
    }

    public func frobenius(): Fp2Element {
    return new Fp2Element(c0, P - c1.mod(P))
    }

    public func inverse(): Fp2Element {
    if (isZero())        {
            throw new ArithmeticException("Fp2Element zero is not invertible") {
    }
    let norm: BigInt = c0 * c0.add(c1 * c1).mod(P)
    let normInv: BigInt = norm.modInverse(P)
    return new Fp2Element(            c0 * normInv.mod(P),            P - c1 * normInv.mod(P))
    }

    public func modPow(exponent: BigInt): Fp2Element {
    if (exponent.sign() < 0)        {
            throw new IllegalArgumentException("negative exponent") {
    }
    let result: Fp2Element = ONE
    let base: Fp2Element = this
    for (i in 0..exponent.bitLength()) {
        if (exponent.testBit(i))            {
                result = result.mul(base) {
        }
        base = base.square()
    }
    return result
    }

    public func sgn0(): Int64 {
    let sign0: Int64 = (if(c0.testBit(0)) { 1 } else { 0 })
    let zero0: Int64 = (if(c0.sign() == 0) { 1 } else { 0 })
    let sign1: Int64 = (if(c1.testBit(0)) { 1 } else { 0 })
    return sign0 | (zero0 & sign1)
    }

    public func sqrtOrNull(): Fp2Element {
    if (isZero()) {
        return ZERO
    }
    // a1 = a^((p - 3) / 4)
    // a0 = alpha^p * alpha = (Frobenius(alpha)) * alpha = norm of alpha in Fp.
    3) / 4)        BigInteger pMinus3Over4 = P - 3.shiftRight(2);        Fp2Element a1 = modPow(pMinus3Over4);        Fp2Element alpha = a1.square().mul(this);a in Fp.        Fp2Element a0 = alpha.frobenius().mul(alpha);        if (a0 == ONE.neg())        {
            return null;
        }
    Fp2Element x0 = a1.mul(this);        if (alpha == ONE.neg())        {
            // multiply by I
            return new Fp2Element(P - x0.c1.mod(P), x0.c0);
        }
    let pMinus1Over2: BigInt = P - BigInteger.ONE.shiftRight(1);        Fp2Element b = ONE.append(alpha).modPow(pMinus1Over2);        return b.mul(x0)
    }

    public func isSquare(): Bool {
    // a is a square in Fp^2 iff a^((p^2 - 1) / 2) = 1.
    2) = 1.        BigInteger qMinus1Over2 = P * P.subtract(BigInteger.ONE).shiftRight(1);        return modPow(qMinus1Over2).equals(ONE)
    }

    public func equals(other: Any): Bool {
    if (!(other instanceof Fp2Element)) {
        return false
    }
    let o: Fp2Element = (other as Fp2Element)
    return c0 == o.c0 && c1 == o.c1
    }

    public func hashCode(): Int64 {
    return c0.hash() * 31 + c1.hash()
    }

    public func toString(): String {
    return "(" + c0.toString(16) + " + " + c1.toString(16) + " * I)"
    }

}