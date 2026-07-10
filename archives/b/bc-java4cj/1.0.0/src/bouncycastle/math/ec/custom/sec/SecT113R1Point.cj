// SecT113R1Point.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecT113R1Point
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECConstants
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::ECPoint::AbstractF2m

class SecT113R1Point {

    public func detach(): ECPoint {
    return new SecT113R1Point(null, getAffineXCoord(), getAffineYCoord())
    }

    public func getYCoord(): ECFieldElement {
    let X: ECFieldElement = x, L = y
    if (this.isInfinity() || X.isZero()) {
        return L
    }
    // Y is actually Lambda (X + Y/X) here; convert to affine value on the fly
    n the fly        ECFieldElement Y = L.append(X).multiply(X)
    let Z: ECFieldElement = zs[0]
    if (!Z.isOne())        {
            Y = Y.divide(Z) {
    }
    return Y
    }

    public func getCompressionYTilde(): Bool {
    let X: ECFieldElement = this.getRawXCoord()
    if (X.isZero()) {
        return false
    }
    let Y: ECFieldElement = this.getRawYCoord()
    // Y is actually Lambda (X + Y/X) here
    Y/X) here        return Y.testBitZero() != X.testBitZero()
    }

    public func add(b: ECPoint): ECPoint {
    if (this.isInfinity()) {
        return b
    }
    if (b.isInfinity()) {
        return this
    }
    let curve: ECCurve = this.getCurve()
    let X1: ECFieldElement = this.x
    let X2: ECFieldElement = b.getRawXCoord()
    if (X1.isZero())        {
            if (X2.isZero())
            {
                return curve.getInfinity();
            }

            return b.add(this) {
    }
    let L1: ECFieldElement = this.y, Z1 = this.zs[0]
    let L2: ECFieldElement = b.getRawYCoord(), Z2 = b.getZCoord(0)
    let Z1IsOne: Bool = Z1.isOne()
    let U2: ECFieldElement = X2, S2 = L2
    if (!Z1IsOne)        {
            U2 = U2 * Z1;
            S2 = S2.multiply(Z1) {
    }
    let Z2IsOne: Bool = Z2.isOne()
    let U1: ECFieldElement = X1, S1 = L1
    if (!Z2IsOne)        {
            U1 = U1 * Z2;
            S1 = S1.multiply(Z2) {
    }
    let A: ECFieldElement = S1.append(S2)
    let B: ECFieldElement = U1.append(U2)
    if (B.isZero())        {
            if (A.isZero())
            {
                return twice();
            }

            return curve.getInfinity() {
    }
    ECFieldElement X3, L3, Z3
    if (X2.isZero())        {
            // TODO This can probably be optimized quite a bit
            ECPoint p = this.normalize();
            X1 = p.getXCoord();
            ECFieldElement Y1 = p.getYCoord();

            ECFieldElement Y2 = L2;
            ECFieldElement L = Y1.append(Y2).divide(X1);

            X3 = L.square().add(L).add(X1).add(curve.getA());
            if (X3.isZero())
            {
                return new SecT113R1Point(curve, X3, curve.getB().sqrt());
            }

            ECFieldElement Y3 = L * X1.append(X3).add(X3).add(Y1);
            L3 = Y3 / X3.add(X3);
            Z3 = curve.fromBigInteger(ECConstants.ONE) {
    }
    else        {
            B = B.square();

            ECFieldElement AU1 = A * U1;
            ECFieldElement AU2 = A * U2;

            X3 = AU1 * AU2;
            if (X3.isZero())
            {
                return new SecT113R1Point(curve, X3, curve.getB().sqrt());
            }

            ECFieldElement ABZ2 = A * B;
            if (!Z2IsOne)
            {
                ABZ2 = ABZ2 * Z2;
            }

            L3 = AU2.append(B).squarePlusProduct(ABZ2, L1.append(Z1));

            Z3 = ABZ2;
            if (!Z1IsOne)
            {
                Z3 = Z3 * Z1;
            }
        }
    return new SecT113R1Point(curve, X3, L3, new ECFieldElement[]{ Z3 }
    )
    }

    public func twice(): ECPoint {
    if (this.isInfinity()) {
        return this
    }
    let curve: ECCurve = this.getCurve()
    let X1: ECFieldElement = this.x
    if (X1.isZero())        {
            // A point with X == 0 is its own additive inverse
            return curve.getInfinity() {
    }
    let L1: ECFieldElement = this.y, Z1 = this.zs[0]
    let Z1IsOne: Bool = Z1.isOne()
    let L1Z1: ECFieldElement = (if(Z1IsOne) { L1 } else { L1 * Z1 })
    let Z1Sq: ECFieldElement = (if(Z1IsOne) { Z1 } else { Z1.square() })
    let a: ECFieldElement = curve.getA()
    let aZ1Sq: ECFieldElement = (if(Z1IsOne) { a } else { a * Z1Sq })
    let T: ECFieldElement = L1.square().add(L1Z1).add(aZ1Sq)
    if (T.isZero())        {
            return new SecT113R1Point(curve, T, curve.getB().sqrt()) {
    }
    let X3: ECFieldElement = T.square()
    let Z3: ECFieldElement = (if(Z1IsOne) { T } else { T * Z1Sq })
    let X1Z1: ECFieldElement = (if(Z1IsOne) { X1 } else { X1 * Z1 })
    let L3: ECFieldElement = X1Z1.squarePlusProduct(T, L1Z1).add(X3).add(Z3)
    return new SecT113R1Point(curve, X3, L3, new ECFieldElement[]{ Z3 }
    )
    }

    public func twicePlus(b: ECPoint): ECPoint {
    if (this.isInfinity()) {
        return b
    }
    if (b.isInfinity())        {
            return twice() {
    }
    let curve: ECCurve = this.getCurve()
    let X1: ECFieldElement = this.x
    if (X1.isZero()) {
        // A point with X == 0 is its own additive inverse
            return b;
    }
    let X2: ECFieldElement = b.getRawXCoord(), Z2 = b.getZCoord(0)
    if (X2.isZero() || !Z2.isOne())        {
            return twice().add(b) {
    }
    let L1: ECFieldElement = this.y, Z1 = this.zs[0]
    let L2: ECFieldElement = b.getRawYCoord()
    let X1Sq: ECFieldElement = X1.square()
    let L1Sq: ECFieldElement = L1.square()
    let Z1Sq: ECFieldElement = Z1.square()
    let L1Z1: ECFieldElement = L1 * Z1
    let T: ECFieldElement = curve.getA().multiply(Z1Sq).add(L1Sq).add(L1Z1)
    let L2plus1: ECFieldElement = L2.addOne()
    let A: ECFieldElement = curve.getA().add(L2plus1).multiply(Z1Sq).add(L1Sq).multiplyPlusProduct(T, X1Sq, Z1Sq)
    let X2Z1Sq: ECFieldElement = X2 * Z1Sq
    let B: ECFieldElement = X2Z1Sq.append(T).square()
    if (B.isZero())        {
            if (A.isZero())
            {
                return b.twice();
            }

            return curve.getInfinity() {
    }
    if (A.isZero())        {
            return new SecT113R1Point(curve, A, curve.getB().sqrt()) {
    }
    let X3: ECFieldElement = A.square().multiply(X2Z1Sq)
    let Z3: ECFieldElement = A * B.multiply(Z1Sq)
    let L3: ECFieldElement = A.append(B).square().multiplyPlusProduct(T, L2plus1, Z3)
    return new SecT113R1Point(curve, X3, L3, new ECFieldElement[]{ Z3 }
    )
    }

    public func negate(): ECPoint {
    if (this.isInfinity()) {
        return this
    }
    let X: ECFieldElement = this.x
    if (X.isZero()) {
        return this
    }
    // L is actually Lambda (X + Y/X) here
    Y/X) here        ECFieldElement L = this.y, Z = this.zs[0];        return new SecT113R1Point(curve, X, L.append(Z), new ECFieldElement[]{ Z }
    )
    }

}