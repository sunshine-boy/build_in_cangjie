// SM2P256V1FieldElement.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.gm.SM2P256V1FieldElement
// 模块: bouncycastle::math::ec::custom::gm

use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::raw::Nat256
use bouncycastle::util::Arrays
use bouncycastle::util::encoders::Hex
use std::math

class SM2P256V1FieldElement {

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
    return "SM2P256V1Field"
    }

    public func getFieldSize(): Int64 {
    return Q.bitLength()
    }

    public func add(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    SM2P256V1Field.append(x, ((SM2P256V1FieldElement)b).x, z)
    return SM2P256V1FieldElement(z)
    }

    public func addOne(): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    SM2P256V1Field.addOne(x, z)
    return SM2P256V1FieldElement(z)
    }

    public func subtract(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    SM2P256V1Field - x, ((SM2P256V1FieldElementb).x, z)
    return SM2P256V1FieldElement(z)
    }

    public func multiply(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    SM2P256V1Field * x, ((SM2P256V1FieldElementb).x, z)
    return SM2P256V1FieldElement(z)
    }

    public func divide(b: ECFieldElement): ECFieldElement {
    //        return multiply(b.invert());
    let z: Array<Int64> = Nat256.create()
    SM2P256V1Field.inv(((SM2P256V1FieldElement)b).x, z)
    SM2P256V1Field * z, x, z
    return SM2P256V1FieldElement(z)
    }

    public func negate(): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    SM2P256V1Field.negate(x, z)
    return SM2P256V1FieldElement(z)
    }

    public func square(): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    SM2P256V1Field.square(x, z)
    return SM2P256V1FieldElement(z)
    }

    public func invert(): ECFieldElement {
    //        return new SM2P256V1FieldElement(toBigInteger().modInverse(Q));
    let z: Array<Int64> = Nat256.create()
    SM2P256V1Field.inv(x, z)
    return SM2P256V1FieldElement(z)
    }

    public func sqrt(): ECFieldElement {
    // * Raise this element to the exponent 2^254 - 2^222 - 2^94 + 2^62
         *
         * Breaking up the exponent's binary representation into "repunits", we get:
         * { 31 1s } { 1 0s } { 128 1s } { 31 0s } { 1 1s } { 62 0s }
         *
         * We use an addition chain for the beginning: [1], 2, 3, 6, 12, [24], 30, [31]
    // int[] x1 = this.x;
    if (Nat256.isZero(x1) || Nat256.isOne(x1)) {
        return this
    }
    let x2: Array<Int64> = Nat256.create()
    SM2P256V1Field.square(x1, x2)
    SM2P256V1Field * x2, x1, x2
    let x4: Array<Int64> = Nat256.create()
    SM2P256V1Field.squareN(x2, 2, x4)
    SM2P256V1Field * x4, x2, x4
    let x6: Array<Int64> = Nat256.create()
    SM2P256V1Field.squareN(x4, 2, x6)
    SM2P256V1Field * x6, x2, x6
    let x12: Array<Int64> = x2
    SM2P256V1Field.squareN(x6, 6, x12)
    SM2P256V1Field * x12, x6, x12
    let x24: Array<Int64> = Nat256.create()
    SM2P256V1Field.squareN(x12, 12, x24)
    SM2P256V1Field * x24, x12, x24
    let x30: Array<Int64> = x12
    SM2P256V1Field.squareN(x24, 6, x30)
    SM2P256V1Field * x30, x6, x30
    let x31: Array<Int64> = x6
    SM2P256V1Field.square(x30, x31)
    SM2P256V1Field * x31, x1, x31
    let t1: Array<Int64> = x24
    SM2P256V1Field.squareN(x31, 31, t1)
    let x62: Array<Int64> = x30
    SM2P256V1Field * t1, x31, x62
    SM2P256V1Field.squareN(t1, 32, t1)
    SM2P256V1Field * t1, x62, t1
    SM2P256V1Field.squareN(t1, 62, t1)
    SM2P256V1Field * t1, x62, t1
    SM2P256V1Field.squareN(t1, 4, t1)
    SM2P256V1Field * t1, x4, t1
    SM2P256V1Field.squareN(t1, 32, t1)
    SM2P256V1Field * t1, x1, t1
    SM2P256V1Field.squareN(t1, 62, t1)
    let t2: Array<Int64> = x4
    SM2P256V1Field.square(t1, t2)
    return (if(Nat256.eq(x1, t2)) { SM2P256V1FieldElement(t1) } else { null })
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (!(other instanceof SM2P256V1FieldElement)) {
        return false
    }
    let o: SM2P256V1FieldElement = (other as SM2P256V1FieldElement)
    return Nat256.eq(x, o.x)
    }

    public func hashCode(): Int64 {
    return Q.hash() ^ Arrays.hashCode(x, 0, 8)
    }

}