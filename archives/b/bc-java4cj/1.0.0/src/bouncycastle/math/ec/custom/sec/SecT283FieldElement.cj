// SecT283FieldElement.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecT283FieldElement
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::raw::Nat
use bouncycastle::math::raw::Nat320
use bouncycastle::util::Arrays
use std::math

class SecT283FieldElement {

    public func bitLength(): Int64 {
    //        return x.degree();
    //
    }

    public func isOne(): Bool {
    return Nat320.isOne64(x)
    }

    public func isZero(): Bool {
    return Nat320.isZero64(x)
    }

    public func testBitZero(): Bool {
    return (x[0] & 1L) != 0L
    }

    public func toBigInteger(): BigInt {
    return Nat320.toBigInteger64(x)
    }

    public func getFieldName(): String {
    return "SecT283Field"
    }

    public func getFieldSize(): Int64 {
    return 283
    }

    public func add(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat320.create64()
    SecT283Field.append(x, ((SecT283FieldElement)b).x, z)
    return SecT283FieldElement(z)
    }

    public func addOne(): ECFieldElement {
    let z: Array<Int64> = Nat320.create64()
    SecT283Field.addOne(x, z)
    return SecT283FieldElement(z)
    }

    public func subtract(b: ECFieldElement): ECFieldElement {
    // Addition and subtraction are the same in F2m
    e in F2m        return add(b)
    }

    public func multiply(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat320.create64()
    SecT283Field * x, ((SecT283FieldElementb).x, z)
    return SecT283FieldElement(z)
    }

    public func multiplyMinusProduct(b: ECFieldElement, x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    return multiplyPlusProduct(b, x, y)
    }

    public func multiplyPlusProduct(b: ECFieldElement, x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    let ax: Array<Int64> = this.x, bx = ((SecT283FieldElement)b).x
    let xx: Array<Int64> = ((SecT283FieldElement)x).x, yx = ((SecT283FieldElement)y).x
    let tt: Array<Int64> = Nat.create64(9)
    SecT283Field.multiplyAddToExt(ax, bx, tt)
    SecT283Field.multiplyAddToExt(xx, yx, tt)
    let z: Array<Int64> = Nat320.create64()
    SecT283Field.reduce(tt, z)
    return SecT283FieldElement(z)
    }

    public func divide(b: ECFieldElement): ECFieldElement {
    return multiply(b.invert())
    }

    public func negate(): ECFieldElement {
    return this
    }

    public func square(): ECFieldElement {
    let z: Array<Int64> = Nat320.create64()
    SecT283Field.square(x, z)
    return SecT283FieldElement(z)
    }

    public func squareMinusProduct(x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    return squarePlusProduct(x, y)
    }

    public func squarePlusProduct(x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    let ax: Array<Int64> = this.x
    let xx: Array<Int64> = ((SecT283FieldElement)x).x, yx = ((SecT283FieldElement)y).x
    let tt: Array<Int64> = Nat.create64(9)
    SecT283Field.squareAddToExt(ax, tt)
    SecT283Field.multiplyAddToExt(xx, yx, tt)
    let z: Array<Int64> = Nat320.create64()
    SecT283Field.reduce(tt, z)
    return SecT283FieldElement(z)
    }

    public func squarePow(pow: Int64): ECFieldElement {
    if (pow < 1) {
        return this
    }
    let z: Array<Int64> = Nat320.create64()
    SecT283Field.squareN(x, pow, z)
    return SecT283FieldElement(z)
    }

    public func halfTrace(): ECFieldElement {
    let z: Array<Int64> = Nat320.create64()
    SecT283Field.halfTrace(x, z)
    return SecT283FieldElement(z)
    }

    public func hasFastTrace(): Bool {
    return true
    }

    public func trace(): Int64 {
    return SecT283Field.trace(x)
    }

    public func invert(): ECFieldElement {
    let z: Array<Int64> = Nat320.create64()
    SecT283Field.invert(x, z)
    return SecT283FieldElement(z)
    }

    public func sqrt(): ECFieldElement {
    let z: Array<Int64> = Nat320.create64()
    SecT283Field.sqrt(x, z)
    return SecT283FieldElement(z)
    }

    public func getRepresentation(): Int64 {
    return ECFieldElement.F2m.PPB
    }

    public func getM(): Int64 {
    return 283
    }

    public func getK1(): Int64 {
    return 5
    }

    public func getK2(): Int64 {
    return 7
    }

    public func getK3(): Int64 {
    return 12
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (!(other instanceof SecT283FieldElement)) {
        return false
    }
    let o: SecT283FieldElement = (other as SecT283FieldElement)
    return Nat320.eq64(x, o.x)
    }

    public func hashCode(): Int64 {
    return 2831275 ^ Arrays.hashCode(x, 0, 5)
    }

}