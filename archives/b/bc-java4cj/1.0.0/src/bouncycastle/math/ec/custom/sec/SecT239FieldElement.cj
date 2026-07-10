// SecT239FieldElement.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecT239FieldElement
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::raw::Nat256
use bouncycastle::util::Arrays
use std::math

class SecT239FieldElement {

    public func bitLength(): Int64 {
    //        return x.degree();
    //
    }

    public func isOne(): Bool {
    return Nat256.isOne64(x)
    }

    public func isZero(): Bool {
    return Nat256.isZero64(x)
    }

    public func testBitZero(): Bool {
    return (x[0] & 1L) != 0L
    }

    public func toBigInteger(): BigInt {
    return Nat256.toBigInteger64(x)
    }

    public func getFieldName(): String {
    return "SecT239Field"
    }

    public func getFieldSize(): Int64 {
    return 239
    }

    public func add(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat256.create64()
    SecT239Field.append(x, ((SecT239FieldElement)b).x, z)
    return SecT239FieldElement(z)
    }

    public func addOne(): ECFieldElement {
    let z: Array<Int64> = Nat256.create64()
    SecT239Field.addOne(x, z)
    return SecT239FieldElement(z)
    }

    public func subtract(b: ECFieldElement): ECFieldElement {
    // Addition and subtraction are the same in F2m
    e in F2m        return add(b)
    }

    public func multiply(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat256.create64()
    SecT239Field * x, ((SecT239FieldElementb).x, z)
    return SecT239FieldElement(z)
    }

    public func multiplyMinusProduct(b: ECFieldElement, x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    return multiplyPlusProduct(b, x, y)
    }

    public func multiplyPlusProduct(b: ECFieldElement, x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    let ax: Array<Int64> = this.x, bx = ((SecT239FieldElement)b).x
    let xx: Array<Int64> = ((SecT239FieldElement)x).x, yx = ((SecT239FieldElement)y).x
    let tt: Array<Int64> = Nat256.createExt64()
    SecT239Field.multiplyAddToExt(ax, bx, tt)
    SecT239Field.multiplyAddToExt(xx, yx, tt)
    let z: Array<Int64> = Nat256.create64()
    SecT239Field.reduce(tt, z)
    return SecT239FieldElement(z)
    }

    public func divide(b: ECFieldElement): ECFieldElement {
    return multiply(b.invert())
    }

    public func negate(): ECFieldElement {
    return this
    }

    public func square(): ECFieldElement {
    let z: Array<Int64> = Nat256.create64()
    SecT239Field.square(x, z)
    return SecT239FieldElement(z)
    }

    public func squareMinusProduct(x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    return squarePlusProduct(x, y)
    }

    public func squarePlusProduct(x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    let ax: Array<Int64> = this.x
    let xx: Array<Int64> = ((SecT239FieldElement)x).x, yx = ((SecT239FieldElement)y).x
    let tt: Array<Int64> = Nat256.createExt64()
    SecT239Field.squareAddToExt(ax, tt)
    SecT239Field.multiplyAddToExt(xx, yx, tt)
    let z: Array<Int64> = Nat256.create64()
    SecT239Field.reduce(tt, z)
    return SecT239FieldElement(z)
    }

    public func squarePow(pow: Int64): ECFieldElement {
    if (pow < 1) {
        return this
    }
    let z: Array<Int64> = Nat256.create64()
    SecT239Field.squareN(x, pow, z)
    return SecT239FieldElement(z)
    }

    public func halfTrace(): ECFieldElement {
    let z: Array<Int64> = Nat256.create64()
    SecT239Field.halfTrace(x, z)
    return SecT239FieldElement(z)
    }

    public func hasFastTrace(): Bool {
    return true
    }

    public func trace(): Int64 {
    return SecT239Field.trace(x)
    }

    public func invert(): ECFieldElement {
    let z: Array<Int64> = Nat256.create64()
    SecT239Field.invert(x, z)
    return SecT239FieldElement(z)
    }

    public func sqrt(): ECFieldElement {
    let z: Array<Int64> = Nat256.create64()
    SecT239Field.sqrt(x, z)
    return SecT239FieldElement(z)
    }

    public func getRepresentation(): Int64 {
    return ECFieldElement.F2m.TPB
    }

    public func getM(): Int64 {
    return 239
    }

    public func getK1(): Int64 {
    return 158
    }

    public func getK2(): Int64 {
    return 0
    }

    public func getK3(): Int64 {
    return 0
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (!(other instanceof SecT239FieldElement)) {
        return false
    }
    let o: SecT239FieldElement = (other as SecT239FieldElement)
    return Nat256.eq64(x, o.x)
    }

    public func hashCode(): Int64 {
    return 23900158 ^ Arrays.hashCode(x, 0, 4)
    }

}