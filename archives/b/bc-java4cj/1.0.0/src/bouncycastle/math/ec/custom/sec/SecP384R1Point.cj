// SecP384R1Point.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP384R1Point
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::raw::Nat
use bouncycastle::math::raw::Nat384

class SecP384R1Point {

    public func detach(): ECPoint {
    return new SecP384R1Point(null, getAffineXCoord(), getAffineYCoord())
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
    let X1: SecP384R1FieldElement = (this.x, Y1 = (SecP384R1FieldElement)this.y as SecP384R1FieldElement)
    let X2: SecP384R1FieldElement = (b.getXCoord(), Y2 = (SecP384R1FieldElement)b.getYCoord() as SecP384R1FieldElement)
    let Z1: SecP384R1FieldElement = (this.zs[0] as SecP384R1FieldElement)
    let Z2: SecP384R1FieldElement = (b.getZCoord(0) as SecP384R1FieldElement)
    var c: Int64
    let tt0: Array<Int64> = Nat.create(24)
    let tt1: Array<Int64> = Nat.create(24)
    let tt2: Array<Int64> = Nat.create(24)
    let t3: Array<Int64> = Nat.create(12)
    let t4: Array<Int64> = Nat.create(12)
    let Z1IsOne: Bool = Z1.isOne()
    int[] U2, S2
    if (Z1IsOne) {
        U2 = X2.x;
            S2 = Y2.x
    }
    else        {
            S2 = t3;
            SecP384R1Field.square(Z1.x, S2, tt0);

            U2 = tt2;
            SecP384R1Field * S2, X2.x, U2, tt0;

            SecP384R1Field * S2, Z1.x, S2, tt0;
            SecP384R1Field * S2, Y2.x, S2, tt0;
        }
    let Z2IsOne: Bool = Z2.isOne()
    int[] U1, S1
    if (Z2IsOne) {
        U1 = X1.x;
            S1 = Y1.x
    }
    else        {
            S1 = t4;
            SecP384R1Field.square(Z2.x, S1, tt0);

            U1 = tt1;
            SecP384R1Field * S1, X1.x, U1, tt0;

            SecP384R1Field * S1, Z2.x, S1, tt0;
            SecP384R1Field * S1, Y1.x, S1, tt0;
        }
    let H: Array<Int64> = Nat.create(12)
    SecP384R1Field - U1, U2, H
    let R: Array<Int64> = Nat.create(12)
    SecP384R1Field - S1, S2, R
    // Check if b == this or b == -this
    == -this        if (Nat.isZero(12, H))        {
            if (Nat.isZero(12, R))
            {
                // this == b, i.e. this must be doubled
                return this.twice();
            }

            // this == -b, i.e. the result is the point at infinity
            return curve.getInfinity();
        }
    let HSquared: Array<Int64> = t3
    SecP384R1Field.square(H, HSquared, tt0)
    let G: Array<Int64> = Nat.create(12)
    SecP384R1Field * HSquared, H, G, tt0
    let V: Array<Int64> = t3
    SecP384R1Field * HSquared, U1, V, tt0
    SecP384R1Field.negate(G, G)
    Nat384.mul(S1, G, tt1)
    c = Nat.addBothTo(12, V, V, G)
    SecP384R1Field.reduce32(c, G)
    let X3: SecP384R1FieldElement = SecP384R1FieldElement(t4)
    SecP384R1Field.square(R, X3.x, tt0)
    SecP384R1Field - X3.x, G, X3.x
    let Y3: SecP384R1FieldElement = SecP384R1FieldElement(G)
    SecP384R1Field - V, X3.x, Y3.x
    Nat384.mul(Y3.x, R, tt2)
    SecP384R1Field.addExt(tt1, tt2, tt1)
    SecP384R1Field.reduce(tt1, Y3.x)
    let Z3: SecP384R1FieldElement = SecP384R1FieldElement(H)
    if (!Z1IsOne)        {
            SecP384R1Field.multiply(Z3.x, Z1.x, Z3.x, tt0) {
    }
    if (!Z2IsOne)        {
            SecP384R1Field.multiply(Z3.x, Z2.x, Z3.x, tt0) {
    }
    let zs: Array<ECFieldElement> = [Z3]
    return SecP384R1Point(curve, X3, Y3, zs)
    }

    public func twice(): ECPoint {
    if (this.isInfinity()) {
        return this
    }
    let curve: ECCurve = this.getCurve()
    let Y1: SecP384R1FieldElement = (this.y as SecP384R1FieldElement)
    if (Y1.isZero())        {
            return curve.getInfinity() {
    }
    let X1: SecP384R1FieldElement = (this.x, Z1 = (SecP384R1FieldElement)this.zs[0] as SecP384R1FieldElement)
    var c: Int64
    let tt0: Array<Int64> = Nat.create(24)
    let t1: Array<Int64> = Nat.create(12)
    let t2: Array<Int64> = Nat.create(12)
    let Y1Squared: Array<Int64> = Nat.create(12)
    SecP384R1Field.square(Y1.x, Y1Squared, tt0)
    let T: Array<Int64> = Nat.create(12)
    SecP384R1Field.square(Y1Squared, T, tt0)
    let Z1IsOne: Bool = Z1.isOne()
    let Z1Squared: Array<Int64> = Z1.x
    if (!Z1IsOne)        {
            Z1Squared = t2;
            SecP384R1Field.square(Z1.x, Z1Squared, tt0) {
    }
    SecP384R1Field - X1.x, Z1Squared, t1
    let M: Array<Int64> = t2
    SecP384R1Field.append(X1.x, Z1Squared, M)
    SecP384R1Field * M, t1, M, tt0
    c = Nat.addBothTo(12, M, M, M)
    SecP384R1Field.reduce32(c, M)
    let S: Array<Int64> = Y1Squared
    SecP384R1Field * Y1Squared, X1.x, S, tt0
    c = Nat.shiftUpBits(12, S, 2, 0)
    SecP384R1Field.reduce32(c, S)
    c = Nat.shiftUpBits(12, T, 3, 0, t1)
    SecP384R1Field.reduce32(c, t1)
    let X3: SecP384R1FieldElement = SecP384R1FieldElement(T)
    SecP384R1Field.square(M, X3.x, tt0)
    SecP384R1Field - X3.x, S, X3.x
    SecP384R1Field - X3.x, S, X3.x
    let Y3: SecP384R1FieldElement = SecP384R1FieldElement(S)
    SecP384R1Field - S, X3.x, Y3.x
    SecP384R1Field * Y3.x, M, Y3.x, tt0
    SecP384R1Field - Y3.x, t1, Y3.x
    let Z3: SecP384R1FieldElement = SecP384R1FieldElement(M)
    SecP384R1Field.twice(Y1.x, Z3.x)
    if (!Z1IsOne)        {
            SecP384R1Field.multiply(Z3.x, Z1.x, Z3.x, tt0) {
    }
    return new SecP384R1Point(curve, X3, Y3, new ECFieldElement[]{ Z3 }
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

    public func negate(): ECPoint {
    if (this.isInfinity()) {
        return this
    }
    return new SecP384R1Point(curve, this.x, this.-y, this.zs)
    }

}