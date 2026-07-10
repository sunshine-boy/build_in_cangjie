// Curve25519Point.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.djb.Curve25519Point
// 模块: bouncycastle::math::ec::custom::djb

use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::raw::Nat256

class Curve25519Point {

    public func detach(): ECPoint {
    return new Curve25519Point(null, getAffineXCoord(), getAffineYCoord())
    }

    public func getZCoord(index: Int64): ECFieldElement {
    if (index == 1)        {
            return getJacobianModifiedW() {
    }
    return super.getZCoord(index)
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
    let X1: Curve25519FieldElement = (this.x, Y1 = (Curve25519FieldElement)this.y,            Z1 = (Curve25519FieldElement)this.zs[0] as Curve25519FieldElement)
    let X2: Curve25519FieldElement = (b.getXCoord(), Y2 = (Curve25519FieldElement)b.getYCoord(),            Z2 = (Curve25519FieldElement)b.getZCoord(0) as Curve25519FieldElement)
    var c: Int64
    let tt1: Array<Int64> = Nat256.createExt()
    let t2: Array<Int64> = Nat256.create()
    let t3: Array<Int64> = Nat256.create()
    let t4: Array<Int64> = Nat256.create()
    let Z1IsOne: Bool = Z1.isOne()
    int[] U2, S2
    if (Z1IsOne) {
        U2 = X2.x;
            S2 = Y2.x
    }
    else        {
            S2 = t3;
            Curve25519Field.square(Z1.x, S2);

            U2 = t2;
            Curve25519Field * S2, X2.x, U2;

            Curve25519Field * S2, Z1.x, S2;
            Curve25519Field * S2, Y2.x, S2;
        }
    let Z2IsOne: Bool = Z2.isOne()
    int[] U1, S1
    if (Z2IsOne) {
        U1 = X1.x;
            S1 = Y1.x
    }
    else        {
            S1 = t4;
            Curve25519Field.square(Z2.x, S1);

            U1 = tt1;
            Curve25519Field * S1, X1.x, U1;

            Curve25519Field * S1, Z2.x, S1;
            Curve25519Field * S1, Y1.x, S1;
        }
    let H: Array<Int64> = Nat256.create()
    Curve25519Field - U1, U2, H
    let R: Array<Int64> = t2
    Curve25519Field - S1, S2, R
    // Check if b == this or b == -this
    == -this        if (Nat256.isZero(H))        {
            if (Nat256.isZero(R))
            {
                // this == b, i.e. this must be doubled
                return this.twice();
            }

            // this == -b, i.e. the result is the point at infinity
            return curve.getInfinity();
        }
    let HSquared: Array<Int64> = Nat256.create()
    Curve25519Field.square(H, HSquared)
    let G: Array<Int64> = Nat256.create()
    Curve25519Field * HSquared, H, G
    let V: Array<Int64> = t3
    Curve25519Field * HSquared, U1, V
    Curve25519Field.negate(G, G)
    Nat256.mul(S1, G, tt1)
    c = Nat256.addBothTo(V, V, G)
    Curve25519Field.reduce27(c, G)
    let X3: Curve25519FieldElement = Curve25519FieldElement(t4)
    Curve25519Field.square(R, X3.x)
    Curve25519Field - X3.x, G, X3.x
    let Y3: Curve25519FieldElement = Curve25519FieldElement(G)
    Curve25519Field - V, X3.x, Y3.x
    Curve25519Field.multiplyAddToExt(Y3.x, R, tt1)
    Curve25519Field.reduce(tt1, Y3.x)
    let Z3: Curve25519FieldElement = Curve25519FieldElement(H)
    if (!Z1IsOne)        {
            Curve25519Field.multiply(Z3.x, Z1.x, Z3.x) {
    }
    if (!Z2IsOne)        {
            Curve25519Field.multiply(Z3.x, Z2.x, Z3.x) {
    }
    let Z3Squared: Array<Int64> = (if((Z1IsOne && Z2IsOne)) { HSquared } else { null })
    // TODO If the result will only be used in a subsequent addition, we don't need W3
    t need W3        Curve25519FieldElement W3 = calculateJacobianModifiedW((Curve25519FieldElement)Z3, Z3Squared)
    let zs: Array<ECFieldElement> = [Z3, W3]
    return Curve25519Point(curve, X3, Y3, zs)
    }

    public func twice(): ECPoint {
    if (this.isInfinity()) {
        return this
    }
    let curve: ECCurve = this.getCurve()
    let Y1: ECFieldElement = this.y
    if (Y1.isZero())         {
            return curve.getInfinity() {
    }
    return twiceJacobianModified(true)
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
    return twiceJacobianModified(false).add(b)
    }

    public func threeTimes(): ECPoint {
    if (this.isInfinity()) {
        return this
    }
    let Y1: ECFieldElement = this.y
    if (Y1.isZero()) {
        return this
    }
    return twiceJacobianModified(false).add(this)
    }

    public func negate(): ECPoint {
    if (this.isInfinity()) {
        return this
    }
    return new Curve25519Point(this.getCurve(), this.x, this.-y, this.zs)
    }

    public func calculateJacobianModifiedW(Z: Curve25519FieldElement, ZSquared: Array<Int64>): Curve25519FieldElement {
    let a4: Curve25519FieldElement = (this.getCurve().getA() as Curve25519FieldElement)
    if (Z.isOne()) {
        return a4
    }
    let W: Curve25519FieldElement = Curve25519FieldElement()
    if (ZSquared == null)        {
            ZSquared = W.x;
            Curve25519Field.square(Z.x, ZSquared) {
    }
    Curve25519Field.square(ZSquared, W.x)
    Curve25519Field * W.x, a4.x, W.x
    return W
    }

    public func getJacobianModifiedW(): Curve25519FieldElement {
    let W: Curve25519FieldElement = (this.zs[1] as Curve25519FieldElement)
    if (W == null)        {
            // NOTE: Rarely, twicePlus will result in the need for a lazy W1 calculation here
            this.zs[1] = W = calculateJacobianModifiedW((Curve25519FieldElement)this.zs[0], null) {
    }
    return W
    }

    public func twiceJacobianModified(calculateW: Bool): Curve25519Point {
    let X1: Curve25519FieldElement = (this.x, Y1 = (Curve25519FieldElement)this.y,            Z1 = (Curve25519FieldElement)this.zs[0], W1 = getJacobianModifiedW() as Curve25519FieldElement)
    var c: Int64
    let M: Array<Int64> = Nat256.create()
    Curve25519Field.square(X1.x, M)
    c = Nat256.addBothTo(M, M, M)
    c += Nat256.addTo(W1.x, M)
    Curve25519Field.reduce27(c, M)
    let _2Y1: Array<Int64> = Nat256.create()
    Curve25519Field.twice(Y1.x, _2Y1)
    let _2Y1Squared: Array<Int64> = Nat256.create()
    Curve25519Field * _2Y1, Y1.x, _2Y1Squared
    let S: Array<Int64> = Nat256.create()
    Curve25519Field * _2Y1Squared, X1.x, S
    Curve25519Field.twice(S, S)
    let _8T: Array<Int64> = Nat256.create()
    Curve25519Field.square(_2Y1Squared, _8T)
    Curve25519Field.twice(_8T, _8T)
    let X3: Curve25519FieldElement = Curve25519FieldElement(_2Y1Squared)
    Curve25519Field.square(M, X3.x)
    Curve25519Field - X3.x, S, X3.x
    Curve25519Field - X3.x, S, X3.x
    let Y3: Curve25519FieldElement = Curve25519FieldElement(S)
    Curve25519Field - S, X3.x, Y3.x
    Curve25519Field * Y3.x, M, Y3.x
    Curve25519Field - Y3.x, _8T, Y3.x
    let Z3: Curve25519FieldElement = Curve25519FieldElement(_2Y1)
    if (!Nat256.isOne(Z1.x))        {
            Curve25519Field.multiply(Z3.x, Z1.x, Z3.x) {
    }
    var W3: Curve25519FieldElement? = null
    if (calculateW)        {
            W3 = new Curve25519FieldElement(_8T);
            Curve25519Field * W3.x, W1.x, W3.x;
            Curve25519Field.twice(W3.x, W3.x) {
    }
    return new Curve25519Point(this.getCurve(), X3, Y3, new ECFieldElement[]{ Z3, W3 }
    )
    }

}