// SecT571R1Point.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecT571R1Point
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECConstants
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::ECPoint::AbstractF2m
use bouncycastle::math::raw::Nat
use bouncycastle::math::raw::Nat576

class SecT571R1Point {

    public func detach(): ECPoint {
    return new SecT571R1Point(null, getAffineXCoord(), getAffineYCoord())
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
    let X1: SecT571FieldElement = (this.x as SecT571FieldElement)
    let X2: SecT571FieldElement = (b.getRawXCoord() as SecT571FieldElement)
    if (X1.isZero())        {
            if (X2.isZero())
            {
                return curve.getInfinity();
            }

            return b.add(this) {
    }
    let L1: SecT571FieldElement = (this.y, Z1 = (SecT571FieldElement)this.zs[0] as SecT571FieldElement)
    let L2: SecT571FieldElement = (b.getRawYCoord(), Z2 = (SecT571FieldElement)b.getZCoord(0) as SecT571FieldElement)
    let t1: Array<Int64> = Nat576.create64()
    let t2: Array<Int64> = Nat576.create64()
    let t3: Array<Int64> = Nat576.create64()
    let t4: Array<Int64> = Nat576.create64()
    let Z1Precomp: Array<Int64> = (if(Z1.isOne()) { null } else { SecT571Field.precompMultiplicand(Z1.x) })
    long[] U2, S2
    if (Z1Precomp == null) {
        U2 = X2.x;
            S2 = L2.x
    }
    else        {
            SecT571Field.multiplyPrecomp(X2.x, Z1Precomp, U2 = t2);
            SecT571Field.multiplyPrecomp(L2.x, Z1Precomp, S2 = t4);
        }
    let Z2Precomp: Array<Int64> = (if(Z2.isOne()) { null } else { SecT571Field.precompMultiplicand(Z2.x) })
    long[] U1, S1
    if (Z2Precomp == null) {
        U1 = X1.x;
            S1 = L1.x
    }
    else        {
            SecT571Field.multiplyPrecomp(X1.x, Z2Precomp, U1 = t1);
            SecT571Field.multiplyPrecomp(L1.x, Z2Precomp, S1 = t3);
        }
    let A: Array<Int64> = t3
    SecT571Field.append(S1, S2, A)
    let B: Array<Int64> = t4
    SecT571Field.append(U1, U2, B)
    if (Nat576.isZero64(B))        {
            if (Nat576.isZero64(A))
            {
                return twice();
            }

            return curve.getInfinity() {
    }
    SecT571FieldElement X3, L3, Z3
    if (X2.isZero())        {
            // TODO This can probably be optimized quite a bit
            ECPoint p = this.normalize();
            X1 = (SecT571FieldElement)p.getXCoord();
            ECFieldElement Y1 = p.getYCoord();

            ECFieldElement Y2 = L2;
            ECFieldElement L = Y1.append(Y2).divide(X1);

            X3 = (SecT571FieldElement)L.square().add(L).add(X1).addOne();
            if (X3.isZero())
            {
                return new SecT571R1Point(curve, X3, SecT571R1Curve.SecT571R1_B_SQRT);
            }

            ECFieldElement Y3 = L * X1.append(X3).add(X3).add(Y1);
            L3 = (SecT571FieldElement)Y3 / X3.add(X3);
            Z3 = (SecT571FieldElement)curve.fromBigInteger(ECConstants.ONE) {
    }
    else        {
            SecT571Field.square(B, B);

            long[] APrecomp = SecT571Field.precompMultiplicand(A);

            long[] AU1 = t1;
            long[] AU2 = t2;

            SecT571Field.multiplyPrecomp(U1, APrecomp, AU1);
            SecT571Field.multiplyPrecomp(U2, APrecomp, AU2);

            X3 = new SecT571FieldElement(t1);
            SecT571Field * AU1, AU2, X3.x;

            if (X3.isZero())
            {
                return new SecT571R1Point(curve, X3, SecT571R1Curve.SecT571R1_B_SQRT);
            }

            Z3 = new SecT571FieldElement(t3);
            SecT571Field.multiplyPrecomp(B, APrecomp, Z3.x);

            if (Z2Precomp != null)
            {
                SecT571Field.multiplyPrecomp(Z3.x, Z2Precomp, Z3.x);
            }

            long[] tt = Nat576.createExt64();

            SecT571Field.append(AU2, B, t4);
            SecT571Field.squareAddToExt(t4, tt);

            SecT571Field.append(L1.x, Z1.x, t4);
            SecT571Field.multiplyAddToExt(t4, Z3.x, tt);

            L3 = new SecT571FieldElement(t4);
            SecT571Field.reduce(tt, L3.x);

            if (Z1Precomp != null)
            {
                SecT571Field.multiplyPrecomp(Z3.x, Z1Precomp, Z3.x);
            }
        }
    return new SecT571R1Point(curve, X3, L3, new ECFieldElement[]{ Z3 }
    )
    }

    public func twice(): ECPoint {
    if (this.isInfinity()) {
        return this
    }
    let curve: ECCurve = this.getCurve()
    let X1: SecT571FieldElement = (this.x as SecT571FieldElement)
    if (X1.isZero())        {
            // A point with X == 0 is its own additive inverse
            return curve.getInfinity() {
    }
    let L1: SecT571FieldElement = (this.y, Z1 = (SecT571FieldElement)this.zs[0] as SecT571FieldElement)
    let t1: Array<Int64> = Nat576.create64()
    let t2: Array<Int64> = Nat576.create64()
    let Z1Precomp: Array<Int64> = (if(Z1.isOne()) { null } else { SecT571Field.precompMultiplicand(Z1.x) })
    long[] L1Z1, Z1Sq
    if (Z1Precomp == null) {
        L1Z1 = L1.x;
            Z1Sq = Z1.x
    }
    else        {
            SecT571Field.multiplyPrecomp(L1.x, Z1Precomp, L1Z1 = t1);
            SecT571Field.square(Z1.x, Z1Sq = t2);
        }
    let T: Array<Int64> = Nat576.create64()
    SecT571Field.square(L1.x, T)
    SecT571Field.addBothTo(L1Z1, Z1Sq, T)
    if (Nat576.isZero64(T))        {
            return new SecT571R1Point(curve, new SecT571FieldElement(T), SecT571R1Curve.SecT571R1_B_SQRT) {
    }
    let tt: Array<Int64> = Nat576.createExt64()
    SecT571Field.multiplyAddToExt(T, L1Z1, tt)
    let X3: SecT571FieldElement = SecT571FieldElement(t1)
    SecT571Field.square(T, X3.x)
    let Z3: SecT571FieldElement = SecT571FieldElement(T)
    if (Z1Precomp != null)        {
            SecT571Field.multiply(Z3.x, Z1Sq, Z3.x) {
    }
    var X1Z1: Array<Int64>
    if (Z1Precomp == null) {
        X1Z1 = X1.x
    }
    else        {
            SecT571Field.multiplyPrecomp(X1.x, Z1Precomp, X1Z1 = t2);
        }
    SecT571Field.squareAddToExt(X1Z1, tt)
    SecT571Field.reduce(tt, t2)
    SecT571Field.addBothTo(X3.x, Z3.x, t2)
    let L3: SecT571FieldElement = SecT571FieldElement(t2)
    return new SecT571R1Point(curve, X3, L3, new ECFieldElement[]{ Z3 }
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
    let X1: SecT571FieldElement = (this.x as SecT571FieldElement)
    if (X1.isZero()) {
        // A point with X == 0 is its own additive inverse
            return b;
    }
    let X2: SecT571FieldElement = (b.getRawXCoord(), Z2 = (SecT571FieldElement)b.getZCoord(0) as SecT571FieldElement)
    if (X2.isZero() || !Z2.isOne())        {
            return twice().add(b) {
    }
    let L1: SecT571FieldElement = (this.y, Z1 = (SecT571FieldElement)this.zs[0] as SecT571FieldElement)
    let L2: SecT571FieldElement = (b.getRawYCoord() as SecT571FieldElement)
    let t1: Array<Int64> = Nat576.create64()
    let t2: Array<Int64> = Nat576.create64()
    let t3: Array<Int64> = Nat576.create64()
    let t4: Array<Int64> = Nat576.create64()
    let X1Sq: Array<Int64> = t1
    SecT571Field.square(X1.x, X1Sq)
    let L1Sq: Array<Int64> = t2
    SecT571Field.square(L1.x, L1Sq)
    let Z1Sq: Array<Int64> = t3
    SecT571Field.square(Z1.x, Z1Sq)
    let L1Z1: Array<Int64> = t4
    SecT571Field * L1.x, Z1.x, L1Z1
    let T: Array<Int64> = L1Z1
    SecT571Field.addBothTo(Z1Sq, L1Sq, T)
    let Z1SqPrecomp: Array<Int64> = SecT571Field.precompMultiplicand(Z1Sq)
    let A: Array<Int64> = t3
    SecT571Field.multiplyPrecomp(L2.x, Z1SqPrecomp, A)
    SecT571Field.append(A, L1Sq, A)
    let tt: Array<Int64> = Nat576.createExt64()
    SecT571Field.multiplyAddToExt(A, T, tt)
    SecT571Field.multiplyPrecompAddToExt(X1Sq, Z1SqPrecomp, tt)
    SecT571Field.reduce(tt, A)
    let X2Z1Sq: Array<Int64> = t1
    SecT571Field.multiplyPrecomp(X2.x, Z1SqPrecomp, X2Z1Sq)
    let B: Array<Int64> = t2
    SecT571Field.append(X2Z1Sq, T, B)
    SecT571Field.square(B, B)
    if (Nat576.isZero64(B))        {
            if (Nat576.isZero64(A))
            {
                return b.twice();
            }

            return curve.getInfinity() {
    }
    if (Nat576.isZero64(A))        {
            return new SecT571R1Point(curve, new SecT571FieldElement(A), SecT571R1Curve.SecT571R1_B_SQRT) {
    }
    let X3: SecT571FieldElement = SecT571FieldElement()
    SecT571Field.square(A, X3.x)
    SecT571Field * X3.x, X2Z1Sq, X3.x
    let Z3: SecT571FieldElement = SecT571FieldElement(t1)
    SecT571Field * A, B, Z3.x
    SecT571Field.multiplyPrecomp(Z3.x, Z1SqPrecomp, Z3.x)
    let L3: SecT571FieldElement = SecT571FieldElement(t2)
    SecT571Field.append(A, B, L3.x)
    SecT571Field.square(L3.x, L3.x)
    Nat.zero64(18, tt)
    SecT571Field.multiplyAddToExt(L3.x, T, tt)
    SecT571Field.addOne(L2.x, t4)
    SecT571Field.multiplyAddToExt(t4, Z3.x, tt)
    SecT571Field.reduce(tt, L3.x)
    return new SecT571R1Point(curve, X3, L3, new ECFieldElement[]{ Z3 }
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
    Y/X) here        ECFieldElement L = this.y, Z = this.zs[0];        return new SecT571R1Point(curve, X, L.append(Z), new ECFieldElement[]{ Z }
    )
    }

}