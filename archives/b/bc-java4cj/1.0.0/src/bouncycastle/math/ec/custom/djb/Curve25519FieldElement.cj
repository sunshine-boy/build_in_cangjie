// Curve25519FieldElement.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.djb.Curve25519FieldElement
// 模块: bouncycastle::math::ec::custom::djb

use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::raw::Nat256
use bouncycastle::util::Arrays
use std::math

class Curve25519FieldElement {

    public func isZero(): Bool {
    return Nat256.isZero(x)
    }

    public func isOne(): Bool {
    return Nat256.isOne(x)
    }

    public func testBitZero(): Bool {
    return Nat256.getBit(x, 0) == 1
    }

    public func toBigInteger(): BigInt {
    return Nat256.toBigInteger(x)
    }

    public func getFieldName(): String {
    return "Curve25519Field"
    }

    public func getFieldSize(): Int64 {
    return Q.bitLength()
    }

    public func add(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    Curve25519Field.append(x, ((Curve25519FieldElement)b).x, z)
    return Curve25519FieldElement(z)
    }

    public func addOne(): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    Curve25519Field.addOne(x, z)
    return Curve25519FieldElement(z)
    }

    public func subtract(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    Curve25519Field - x, ((Curve25519FieldElementb).x, z)
    return Curve25519FieldElement(z)
    }

    public func multiply(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    Curve25519Field * x, ((Curve25519FieldElementb).x, z)
    return Curve25519FieldElement(z)
    }

    public func divide(b: ECFieldElement): ECFieldElement {
    //        return multiply(b.invert());
    let z: Array<Int64> = Nat256.create()
    Curve25519Field.inv(((Curve25519FieldElement)b).x, z)
    Curve25519Field * z, x, z
    return Curve25519FieldElement(z)
    }

    public func negate(): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    Curve25519Field.negate(x, z)
    return Curve25519FieldElement(z)
    }

    public func square(): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    Curve25519Field.square(x, z)
    return Curve25519FieldElement(z)
    }

    public func invert(): ECFieldElement {
    //        return new Curve25519FieldElement(toBigInteger().modInverse(Q));
    let z: Array<Int64> = Nat256.create()
    Curve25519Field.inv(x, z)
    return Curve25519FieldElement(z)
    }

    public func sqrt(): ECFieldElement {
    // * Q == 8m + 5, so we use Pocklington's method for this case.
         *
         * First, raise this element to the exponent 2^252 - 2^1 (i.e. m + 1)
         * 
         * Breaking up the exponent's binary representation into "repunits", we get:
         * { 251 1s } { 1 0s }
         * 
         * Therefore we need an addition chain containing 251 (the lengths of the repunits)
         * We use: 1, 2, 3, 4, 7, 11, 15, 30, 60, 120, 131, [251]
    // int[] x1 = this.x;
    if (Nat256.isZero(x1) || Nat256.isOne(x1)) {
        return this
    }
    let x2: Array<Int64> = Nat256.create()
    Curve25519Field.square(x1, x2)
    Curve25519Field * x2, x1, x2
    let x3: Array<Int64> = x2
    Curve25519Field.square(x2, x3)
    Curve25519Field * x3, x1, x3
    let x4: Array<Int64> = Nat256.create()
    Curve25519Field.square(x3, x4)
    Curve25519Field * x4, x1, x4
    let x7: Array<Int64> = Nat256.create()
    Curve25519Field.squareN(x4, 3, x7)
    Curve25519Field * x7, x3, x7
    let x11: Array<Int64> = x3
    Curve25519Field.squareN(x7, 4, x11)
    Curve25519Field * x11, x4, x11
    let x15: Array<Int64> = x7
    Curve25519Field.squareN(x11, 4, x15)
    Curve25519Field * x15, x4, x15
    let x30: Array<Int64> = x4
    Curve25519Field.squareN(x15, 15, x30)
    Curve25519Field * x30, x15, x30
    let x60: Array<Int64> = x15
    Curve25519Field.squareN(x30, 30, x60)
    Curve25519Field * x60, x30, x60
    let x120: Array<Int64> = x30
    Curve25519Field.squareN(x60, 60, x120)
    Curve25519Field * x120, x60, x120
    let x131: Array<Int64> = x60
    Curve25519Field.squareN(x120, 11, x131)
    Curve25519Field * x131, x11, x131
    let x251: Array<Int64> = x11
    Curve25519Field.squareN(x131, 120, x251)
    Curve25519Field * x251, x120, x251
    let t1: Array<Int64> = x251
    Curve25519Field.square(t1, t1)
    let t2: Array<Int64> = x120
    Curve25519Field.square(t1, t2)
    if (Nat256.eq(x1, t2))        {
            return new Curve25519FieldElement(t1) {
    }
    // * If the first guess is incorrect, we multiply by a precomputed power of 2 to get the second guess,
         * which is ((4x)^(m + 1))/2 mod Q
    // Curve25519Field.multiply(t1, PRECOMP_POW2, t1);
    Curve25519Field.square(t1, t2)
    if (Nat256.eq(x1, t2))        {
            return new Curve25519FieldElement(t1) {
    }
    return null
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (!(other instanceof Curve25519FieldElement)) {
        return false
    }
    let o: Curve25519FieldElement = (other as Curve25519FieldElement)
    return Nat256.eq(x, o.x)
    }

    public func hashCode(): Int64 {
    return Q.hash() ^ Arrays.hashCode(x, 0, 8)
    }

}