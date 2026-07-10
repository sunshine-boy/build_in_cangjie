// SecT571FieldElement.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecT571FieldElement
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::raw::Nat576
use bouncycastle::util::Arrays
use std::math

class SecT571FieldElement {

    public func bitLength(): Int64 {
    //        return x.degree();
    //
    }

    public func isOne(): Bool {
    return Nat576.isOne64(x)
    }

    public func isZero(): Bool {
    return Nat576.isZero64(x)
    }

    public func testBitZero(): Bool {
    return (x[0] & 1L) != 0L
    }

    public func toBigInteger(): BigInt {
    return Nat576.toBigInteger64(x)
    }

    public func getFieldName(): String {
    return "SecT571Field"
    }

    public func getFieldSize(): Int64 {
    return 571
    }

    public func add(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat576.create64()
    SecT571Field.append(x, ((SecT571FieldElement)b).x, z)
    return SecT571FieldElement(z)
    }

    public func addOne(): ECFieldElement {
    let z: Array<Int64> = Nat576.create64()
    SecT571Field.addOne(x, z)
    return SecT571FieldElement(z)
    }

    public func subtract(b: ECFieldElement): ECFieldElement {
    // Addition and subtraction are the same in F2m
    e in F2m        return add(b)
    }

    public func multiply(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat576.create64()
    SecT571Field * x, ((SecT571FieldElementb).x, z)
    return SecT571FieldElement(z)
    }

    public func multiplyMinusProduct(b: ECFieldElement, x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    return multiplyPlusProduct(b, x, y)
    }

    public func multiplyPlusProduct(b: ECFieldElement, x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    let ax: Array<Int64> = this.x, bx = ((SecT571FieldElement)b).x
    let xx: Array<Int64> = ((SecT571FieldElement)x).x, yx = ((SecT571FieldElement)y).x
    let tt: Array<Int64> = Nat576.createExt64()
    SecT571Field.multiplyAddToExt(ax, bx, tt)
    SecT571Field.multiplyAddToExt(xx, yx, tt)
    let z: Array<Int64> = Nat576.create64()
    SecT571Field.reduce(tt, z)
    return SecT571FieldElement(z)
    }

    public func divide(b: ECFieldElement): ECFieldElement {
    return multiply(b.invert())
    }

    public func negate(): ECFieldElement {
    return this
    }

    public func square(): ECFieldElement {
    let z: Array<Int64> = Nat576.create64()
    SecT571Field.square(x, z)
    return SecT571FieldElement(z)
    }

    public func squareMinusProduct(x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    return squarePlusProduct(x, y)
    }

    public func squarePlusProduct(x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    let ax: Array<Int64> = this.x
    let xx: Array<Int64> = ((SecT571FieldElement)x).x, yx = ((SecT571FieldElement)y).x
    let tt: Array<Int64> = Nat576.createExt64()
    SecT571Field.squareAddToExt(ax, tt)
    SecT571Field.multiplyAddToExt(xx, yx, tt)
    let z: Array<Int64> = Nat576.create64()
    SecT571Field.reduce(tt, z)
    return SecT571FieldElement(z)
    }

    public func squarePow(pow: Int64): ECFieldElement {
    if (pow < 1) {
        return this
    }
    let z: Array<Int64> = Nat576.create64()
    SecT571Field.squareN(x, pow, z)
    return SecT571FieldElement(z)
    }

    public func halfTrace(): ECFieldElement {
    let z: Array<Int64> = Nat576.create64()
    SecT571Field.halfTrace(x, z)
    return SecT571FieldElement(z)
    }

    public func hasFastTrace(): Bool {
    return true
    }

    public func trace(): Int64 {
    return SecT571Field.trace(x)
    }

    public func invert(): ECFieldElement {
    let z: Array<Int64> = Nat576.create64()
    SecT571Field.invert(x, z)
    return SecT571FieldElement(z)
    }

    public func sqrt(): ECFieldElement {
    let z: Array<Int64> = Nat576.create64()
    SecT571Field.sqrt(x, z)
    return SecT571FieldElement(z)
    }

    public func getRepresentation(): Int64 {
    return ECFieldElement.F2m.PPB
    }

    public func getM(): Int64 {
    return 571
    }

    public func getK1(): Int64 {
    return 2
    }

    public func getK2(): Int64 {
    return 5
    }

    public func getK3(): Int64 {
    return 10
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (!(other instanceof SecT571FieldElement)) {
        return false
    }
    let o: SecT571FieldElement = (other as SecT571FieldElement)
    return Nat576.eq64(x, o.x)
    }

    public func hashCode(): Int64 {
    return 5711052 ^ Arrays.hashCode(x, 0, 9)
    }

}