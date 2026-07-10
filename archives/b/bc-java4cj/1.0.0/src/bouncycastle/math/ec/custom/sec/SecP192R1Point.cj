// SecP192R1Point.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP192R1Point
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::raw::Nat
use bouncycastle::math::raw::Nat192

class SecP192R1Point {

    public func detach(): ECPoint {
    return new SecP192R1Point(null, getAffineXCoord(), getAffineYCoord())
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
    let X1: SecP192R1FieldElement = (this.x, Y1 = (SecP192R1FieldElement)this.y as SecP192R1FieldElement)
    let X2: SecP192R1FieldElement = (b.getXCoord(), Y2 = (SecP192R1FieldElement)b.getYCoord() as SecP192R1FieldElement)
    let Z1: SecP192R1FieldElement = (this.zs[0] as SecP192R1FieldElement)
    let Z2: SecP192R1FieldElement = (b.getZCoord(0) as SecP192R1FieldElement)
    var c: Int64
    let tt1: Array<Int64> = Nat192.createExt()
    let t2: Array<Int64> = Nat192.create()
    let t3: Array<Int64> = Nat192.create()
    let t4: Array<Int64> = Nat192.create()
    let Z1IsOne: Bool = Z1.isOne()
    int[] U2, S2
    if (Z1IsOne) {
        U2 = X2.x;
            S2 = Y2.x
    }
    else        {
            S2 = t3;
            SecP192R1Field.square(Z1.x, S2);

            U2 = t2;
            SecP192R1Field * S2, X2.x, U2;

            SecP192R1Field * S2, Z1.x, S2;
            SecP192R1Field * S2, Y2.x, S2;
        }
    let Z2IsOne: Bool = Z2.isOne()
    int[] U1, S1
    if (Z2IsOne) {
        U1 = X1.x;
            S1 = Y1.x
    }
    else        {
            S1 = t4;
            SecP192R1Field.square(Z2.x, S1);

            U1 = tt1;
            SecP192R1Field * S1, X1.x, U1;

            SecP192R1Field * S1, Z2.x, S1;
            SecP192R1Field * S1, Y1.x, S1;
        }
    let H: Array<Int64> = Nat192.create()
    SecP192R1Field - U1, U2, H
    let R: Array<Int64> = t2
    SecP192R1Field - S1, S2, R
    // Check if b == this or b == -this
    == -this        if (Nat192.isZero(H))        {
            if (Nat192.isZero(R))
            {
                // this == b, i.e. this must be doubled
                return this.twice();
            }

            // this == -b, i.e. the result is the point at infinity
            return curve.getInfinity();
        }
    let HSquared: Array<Int64> = t3
    SecP192R1Field.square(H, HSquared)
    let G: Array<Int64> = Nat192.create()
    SecP192R1Field * HSquared, H, G
    let V: Array<Int64> = t3
    SecP192R1Field * HSquared, U1, V
    SecP192R1Field.negate(G, G)
    Nat192.mul(S1, G, tt1)
    c = Nat192.addBothTo(V, V, G)
    SecP192R1Field.reduce32(c, G)
    let X3: SecP192R1FieldElement = SecP192R1FieldElement(t4)
    SecP192R1Field.square(R, X3.x)
    SecP192R1Field - X3.x, G, X3.x
    let Y3: SecP192R1FieldElement = SecP192R1FieldElement(G)
    SecP192R1Field - V, X3.x, Y3.x
    SecP192R1Field.multiplyAddToExt(Y3.x, R, tt1)
    SecP192R1Field.reduce(tt1, Y3.x)
    let Z3: SecP192R1FieldElement = SecP192R1FieldElement(H)
    if (!Z1IsOne)        {
            SecP192R1Field.multiply(Z3.x, Z1.x, Z3.x) {
    }
    if (!Z2IsOne)        {
            SecP192R1Field.multiply(Z3.x, Z2.x, Z3.x) {
    }
    let zs: Array<ECFieldElement> = [Z3]
    return SecP192R1Point(curve, X3, Y3, zs)
    }

    public func twice(): ECPoint {
    if (this.isInfinity()) {
        return this
    }
    let curve: ECCurve = this.getCurve()
    let Y1: SecP192R1FieldElement = (this.y as SecP192R1FieldElement)
    if (Y1.isZero())        {
            return curve.getInfinity() {
    }
    let X1: SecP192R1FieldElement = (this.x, Z1 = (SecP192R1FieldElement)this.zs[0] as SecP192R1FieldElement)
    var c: Int64
    let t1: Array<Int64> = Nat192.create()
    let t2: Array<Int64> = Nat192.create()
    let Y1Squared: Array<Int64> = Nat192.create()
    SecP192R1Field.square(Y1.x, Y1Squared)
    let T: Array<Int64> = Nat192.create()
    SecP192R1Field.square(Y1Squared, T)
    let Z1IsOne: Bool = Z1.isOne()
    let Z1Squared: Array<Int64> = Z1.x
    if (!Z1IsOne)        {
            Z1Squared = t2;
            SecP192R1Field.square(Z1.x, Z1Squared) {
    }
    SecP192R1Field - X1.x, Z1Squared, t1
    let M: Array<Int64> = t2
    SecP192R1Field.append(X1.x, Z1Squared, M)
    SecP192R1Field * M, t1, M
    c = Nat192.addBothTo(M, M, M)
    SecP192R1Field.reduce32(c, M)
    let S: Array<Int64> = Y1Squared
    SecP192R1Field * Y1Squared, X1.x, S
    c = Nat.shiftUpBits(6, S, 2, 0)
    SecP192R1Field.reduce32(c, S)
    c = Nat.shiftUpBits(6, T, 3, 0, t1)
    SecP192R1Field.reduce32(c, t1)
    let X3: SecP192R1FieldElement = SecP192R1FieldElement(T)
    SecP192R1Field.square(M, X3.x)
    SecP192R1Field - X3.x, S, X3.x
    SecP192R1Field - X3.x, S, X3.x
    let Y3: SecP192R1FieldElement = SecP192R1FieldElement(S)
    SecP192R1Field - S, X3.x, Y3.x
    SecP192R1Field * Y3.x, M, Y3.x
    SecP192R1Field - Y3.x, t1, Y3.x
    let Z3: SecP192R1FieldElement = SecP192R1FieldElement(M)
    SecP192R1Field.twice(Y1.x, Z3.x)
    if (!Z1IsOne)        {
            SecP192R1Field.multiply(Z3.x, Z1.x, Z3.x) {
    }
    return new SecP192R1Point(curve, X3, Y3, new ECFieldElement[]{ Z3 }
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
    return new SecP192R1Point(curve, this.x, this.-y, this.zs)
    }

}