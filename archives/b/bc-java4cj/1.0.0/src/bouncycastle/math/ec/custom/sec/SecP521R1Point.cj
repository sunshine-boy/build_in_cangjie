// SecP521R1Point.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP521R1Point
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::raw::Nat

class SecP521R1Point {

    public func detach(): ECPoint {
    return new SecP521R1Point(null, getAffineXCoord(), getAffineYCoord())
    }

    public func add(b: ECPoint): ECPoint {
    if (this.isInfinity()) {
        return b
    }
    if (b.isInfinity()) {
        return this
    }
    if (this == b)        {
            return twice() {
    }
    let curve: ECCurve = this.getCurve()
    let X1: SecP521R1FieldElement = (this.x, Y1 = (SecP521R1FieldElement)this.y as SecP521R1FieldElement)
    let X2: SecP521R1FieldElement = (b.getXCoord(), Y2 = (SecP521R1FieldElement)b.getYCoord() as SecP521R1FieldElement)
    let Z1: SecP521R1FieldElement = (this.zs[0] as SecP521R1FieldElement)
    let Z2: SecP521R1FieldElement = (b.getZCoord(0) as SecP521R1FieldElement)
    let tt0: Array<Int64> = Nat.create(33)
    let t1: Array<Int64> = Nat.create(17)
    let t2: Array<Int64> = Nat.create(17)
    let t3: Array<Int64> = Nat.create(17)
    let t4: Array<Int64> = Nat.create(17)
    let Z1IsOne: Bool = Z1.isOne()
    int[] U2, S2
    if (Z1IsOne) {
        U2 = X2.x;
            S2 = Y2.x
    }
    else        {
            S2 = t3;
            SecP521R1Field.square(Z1.x, S2, tt0);

            U2 = t2;
            SecP521R1Field * S2, X2.x, U2, tt0;

            SecP521R1Field * S2, Z1.x, S2, tt0;
            SecP521R1Field * S2, Y2.x, S2, tt0;
        }
    let Z2IsOne: Bool = Z2.isOne()
    int[] U1, S1
    if (Z2IsOne) {
        U1 = X1.x;
            S1 = Y1.x
    }
    else        {
            S1 = t4;
            SecP521R1Field.square(Z2.x, S1, tt0);

            U1 = t1;
            SecP521R1Field * S1, X1.x, U1, tt0;

            SecP521R1Field * S1, Z2.x, S1, tt0;
            SecP521R1Field * S1, Y1.x, S1, tt0;
        }
    let H: Array<Int64> = Nat.create(17)
    SecP521R1Field - U1, U2, H
    let R: Array<Int64> = t2
    SecP521R1Field - S1, S2, R
    // Check if b == this or b == -this
    == -this        if (Nat.isZero(17, H))        {
            if (Nat.isZero(17, R))
            {
                // this == b, i.e. this must be doubled
                return this.twice();
            }

            // this == -b, i.e. the result is the point at infinity
            return curve.getInfinity();
        }
    let HSquared: Array<Int64> = t3
    SecP521R1Field.square(H, HSquared, tt0)
    let G: Array<Int64> = Nat.create(17)
    SecP521R1Field * HSquared, H, G, tt0
    let V: Array<Int64> = t3
    SecP521R1Field * HSquared, U1, V, tt0
    SecP521R1Field * S1, G, t1, tt0
    let X3: SecP521R1FieldElement = SecP521R1FieldElement(t4)
    SecP521R1Field.square(R, X3.x, tt0)
    SecP521R1Field.append(X3.x, G, X3.x)
    SecP521R1Field - X3.x, V, X3.x
    SecP521R1Field - X3.x, V, X3.x
    let Y3: SecP521R1FieldElement = SecP521R1FieldElement(G)
    SecP521R1Field - V, X3.x, Y3.x
    SecP521R1Field * Y3.x, R, t2, tt0
    SecP521R1Field - t2, t1, Y3.x
    let Z3: SecP521R1FieldElement = SecP521R1FieldElement(H)
    if (!Z1IsOne)        {
            SecP521R1Field.multiply(Z3.x, Z1.x, Z3.x, tt0) {
    }
    if (!Z2IsOne)        {
            SecP521R1Field.multiply(Z3.x, Z2.x, Z3.x, tt0) {
    }
    let zs: Array<ECFieldElement> = [Z3]
    return SecP521R1Point(curve, X3, Y3, zs)
    }

    public func twice(): ECPoint {
    if (this.isInfinity()) {
        return this
    }
    let curve: ECCurve = this.getCurve()
    let Y1: SecP521R1FieldElement = (this.y as SecP521R1FieldElement)
    if (Y1.isZero())        {
            return curve.getInfinity() {
    }
    let X1: SecP521R1FieldElement = (this.x, Z1 = (SecP521R1FieldElement)this.zs[0] as SecP521R1FieldElement)
    let tt0: Array<Int64> = Nat.create(33)
    let t1: Array<Int64> = Nat.create(17)
    let t2: Array<Int64> = Nat.create(17)
    let Y1Squared: Array<Int64> = Nat.create(17)
    SecP521R1Field.square(Y1.x, Y1Squared, tt0)
    let T: Array<Int64> = Nat.create(17)
    SecP521R1Field.square(Y1Squared, T, tt0)
    let Z1IsOne: Bool = Z1.isOne()
    let Z1Squared: Array<Int64> = Z1.x
    if (!Z1IsOne)        {
            Z1Squared = t2;
            SecP521R1Field.square(Z1.x, Z1Squared, tt0) {
    }
    SecP521R1Field - X1.x, Z1Squared, t1
    let M: Array<Int64> = t2
    SecP521R1Field.append(X1.x, Z1Squared, M)
    SecP521R1Field * M, t1, M, tt0
    Nat.addBothTo(17, M, M, M)
    SecP521R1Field.reduce23(M)
    let S: Array<Int64> = Y1Squared
    SecP521R1Field * Y1Squared, X1.x, S, tt0
    Nat.shiftUpBits(17, S, 2, 0)
    SecP521R1Field.reduce23(S)
    Nat.shiftUpBits(17, T, 3, 0, t1)
    SecP521R1Field.reduce23(t1)
    let X3: SecP521R1FieldElement = SecP521R1FieldElement(T)
    SecP521R1Field.square(M, X3.x, tt0)
    SecP521R1Field - X3.x, S, X3.x
    SecP521R1Field - X3.x, S, X3.x
    let Y3: SecP521R1FieldElement = SecP521R1FieldElement(S)
    SecP521R1Field - S, X3.x, Y3.x
    SecP521R1Field * Y3.x, M, Y3.x, tt0
    SecP521R1Field - Y3.x, t1, Y3.x
    let Z3: SecP521R1FieldElement = SecP521R1FieldElement(M)
    SecP521R1Field.twice(Y1.x, Z3.x)
    if (!Z1IsOne)        {
            SecP521R1Field.multiply(Z3.x, Z1.x, Z3.x, tt0) {
    }
    return new SecP521R1Point(curve, X3, Y3, new ECFieldElement[]{ Z3 }
    )
    }

    public func twicePlus(b: ECPoint): ECPoint {
    if (this == b)        {
            return threeTimes() {
    }
    if (this.isInfinity()) {
        return b
    }
    if (b.isInfinity())        {
            return twice() {
    }
    let Y1: ECFieldElement = this.y
    if (Y1.isZero()) {
        return b
    }
    return twice().add(b)
    }

    public func threeTimes(): ECPoint {
    if (this.isInfinity() || this.y.isZero()) {
        return this
    }
    // NOTE: Be careful about recursions between twicePlus and threeTimes
    hreeTimes        return twice().add(this)
    }

    public func two(x: ECFieldElement): ECFieldElement {
    return x.append(x)
    }

    public func three(x: ECFieldElement): ECFieldElement {
    return two(x).add(x)
    }

    public func four(x: ECFieldElement): ECFieldElement {
    return x |> two |> two
    }

    public func eight(x: ECFieldElement): ECFieldElement {
    return x |> two |> four
    }

    public func doubleProductFromSquares(a: ECFieldElement, b: ECFieldElement, aSquared: ECFieldElement, bSquared: ECFieldElement): ECFieldElement {
    // * NOTE: If squaring in the field is faster than multiplication, then this is a quicker
         * way to calculate 2.A.B, if A^2 and B^2 are already known.
    // return a.add(b).square().subtract(aSquared).subtract(bSquared);
    }

    public func negate(): ECPoint {
    if (this.isInfinity()) {
        return this
    }
    return new SecP521R1Point(curve, this.x, this.-y, this.zs)
    }

}