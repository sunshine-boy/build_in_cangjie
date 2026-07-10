// SecT163FieldElement.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecT163FieldElement
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::raw::Nat192
use bouncycastle::util::Arrays
use std::math

class SecT163FieldElement {

    public func bitLength(): Int64 {
    //        return x.degree();
    //
    }

    public func isOne(): Bool {
    return Nat192.isOne64(x)
    }

    public func isZero(): Bool {
    return Nat192.isZero64(x)
    }

    public func testBitZero(): Bool {
    return (x[0] & 1L) != 0L
    }

    public func toBigInteger(): BigInt {
    return Nat192.toBigInteger64(x)
    }

    public func getFieldName(): String {
    return "SecT163Field"
    }

    public func getFieldSize(): Int64 {
    return 163
    }

    public func add(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat192.create64()
    SecT163Field.append(x, ((SecT163FieldElement)b).x, z)
    return SecT163FieldElement(z)
    }

    public func addOne(): ECFieldElement {
    let z: Array<Int64> = Nat192.create64()
    SecT163Field.addOne(x, z)
    return SecT163FieldElement(z)
    }

    public func subtract(b: ECFieldElement): ECFieldElement {
    // Addition and subtraction are the same in F2m
    e in F2m        return add(b)
    }

    public func multiply(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat192.create64()
    SecT163Field * x, ((SecT163FieldElementb).x, z)
    return SecT163FieldElement(z)
    }

    public func multiplyMinusProduct(b: ECFieldElement, x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    return multiplyPlusProduct(b, x, y)
    }

    public func multiplyPlusProduct(b: ECFieldElement, x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    let ax: Array<Int64> = this.x, bx = ((SecT163FieldElement)b).x
    let xx: Array<Int64> = ((SecT163FieldElement)x).x, yx = ((SecT163FieldElement)y).x
    let tt: Array<Int64> = Nat192.createExt64()
    SecT163Field.multiplyAddToExt(ax, bx, tt)
    SecT163Field.multiplyAddToExt(xx, yx, tt)
    let z: Array<Int64> = Nat192.create64()
    SecT163Field.reduce(tt, z)
    return SecT163FieldElement(z)
    }

    public func divide(b: ECFieldElement): ECFieldElement {
    return multiply(b.invert())
    }

    public func negate(): ECFieldElement {
    return this
    }

    public func square(): ECFieldElement {
    let z: Array<Int64> = Nat192.create64()
    SecT163Field.square(x, z)
    return SecT163FieldElement(z)
    }

    public func squareMinusProduct(x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    return squarePlusProduct(x, y)
    }

    public func squarePlusProduct(x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    let ax: Array<Int64> = this.x
    let xx: Array<Int64> = ((SecT163FieldElement)x).x, yx = ((SecT163FieldElement)y).x
    let tt: Array<Int64> = Nat192.createExt64()
    SecT163Field.squareAddToExt(ax, tt)
    SecT163Field.multiplyAddToExt(xx, yx, tt)
    let z: Array<Int64> = Nat192.create64()
    SecT163Field.reduce(tt, z)
    return SecT163FieldElement(z)
    }

    public func squarePow(pow: Int64): ECFieldElement {
    if (pow < 1) {
        return this
    }
    let z: Array<Int64> = Nat192.create64()
    SecT163Field.squareN(x, pow, z)
    return SecT163FieldElement(z)
    }

    public func halfTrace(): ECFieldElement {
    let z: Array<Int64> = Nat192.create64()
    SecT163Field.halfTrace(x, z)
    return SecT163FieldElement(z)
    }

    public func hasFastTrace(): Bool {
    return true
    }

    public func trace(): Int64 {
    return SecT163Field.trace(x)
    }

    public func invert(): ECFieldElement {
    let z: Array<Int64> = Nat192.create64()
    SecT163Field.invert(x, z)
    return SecT163FieldElement(z)
    }

    public func sqrt(): ECFieldElement {
    let z: Array<Int64> = Nat192.create64()
    SecT163Field.sqrt(x, z)
    return SecT163FieldElement(z)
    }

    public func getRepresentation(): Int64 {
    return ECFieldElement.F2m.PPB
    }

    public func getM(): Int64 {
    return 163
    }

    public func getK1(): Int64 {
    return 3
    }

    public func getK2(): Int64 {
    return 6
    }

    public func getK3(): Int64 {
    return 7
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (!(other instanceof SecT163FieldElement)) {
        return false
    }
    let o: SecT163FieldElement = (other as SecT163FieldElement)
    return Nat192.eq64(x, o.x)
    }

    public func hashCode(): Int64 {
    return 163763 ^ Arrays.hashCode(x, 0, 3)
    }

}