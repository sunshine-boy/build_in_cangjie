// SecP128R1FieldElement.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP128R1FieldElement
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::raw::Nat128
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use bouncycastle::util::encoders::Hex
use std::math

class SecP128R1FieldElement {

    public func isZero(): Bool {
    return Nat128.isZero(x)
    }

    public func isOne(): Bool {
    return Nat128.isOne(x)
    }

    public func testBitZero(): Bool {
    return Nat128.getBit(x, 0) == 1
    }

    public func toBigInteger(): BigInt {
    return Nat128.toBigInteger(x)
    }

    public func encodeTo(buf: Array<Int8>, off: Int64) {
    var i = 3
    while (i >= 0) {
        Pack.intToBigEndian(x[i], buf, off + ((3 - i) << 2))
        --i
    }
    }

    public func getEncodedLength(): Int64 {
    return 16
    }

    public func getFieldName(): String {
    return "SecP128R1Field"
    }

    public func getFieldSize(): Int64 {
    return 128
    }

    public func add(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat128.create()
    SecP128R1Field.append(x, ((SecP128R1FieldElement)b).x, z)
    return SecP128R1FieldElement(z)
    }

    public func addOne(): ECFieldElement {
    let z: Array<Int64> = Nat128.create()
    SecP128R1Field.addOne(x, z)
    return SecP128R1FieldElement(z)
    }

    public func subtract(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat128.create()
    SecP128R1Field - x, ((SecP128R1FieldElementb).x, z)
    return SecP128R1FieldElement(z)
    }

    public func multiply(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat128.create()
    SecP128R1Field * x, ((SecP128R1FieldElementb).x, z)
    return SecP128R1FieldElement(z)
    }

    public func divide(b: ECFieldElement): ECFieldElement {
    //        return multiply(b.invert());
    let z: Array<Int64> = Nat128.create()
    SecP128R1Field.inv(((SecP128R1FieldElement)b).x, z)
    SecP128R1Field * z, x, z
    return SecP128R1FieldElement(z)
    }

    public func negate(): ECFieldElement {
    let z: Array<Int64> = Nat128.create()
    SecP128R1Field.negate(x, z)
    return SecP128R1FieldElement(z)
    }

    public func square(): ECFieldElement {
    let z: Array<Int64> = Nat128.create()
    SecP128R1Field.square(x, z)
    return SecP128R1FieldElement(z)
    }

    public func invert(): ECFieldElement {
    //        return new SecP128R1FieldElement(toBigInteger().modInverse(Q));
    let z: Array<Int64> = Nat128.create()
    SecP128R1Field.inv(x, z)
    return SecP128R1FieldElement(z)
    }

    public func sqrt(): ECFieldElement {
    // * Raise this element to the exponent 2^126 - 2^95
         *
         * Breaking up the exponent's binary representation into "repunits", we get:
         *     { 31 1s } { 95 0s }
         *
         * Therefore we need an addition chain containing 31 (the length of the repunit) We use:
         *     1, 2, 4, 8, 10, 20, 30, [31]
    // int[] x1 = this.x;
    if (Nat128.isZero(x1) || Nat128.isOne(x1)) {
        return this
    }
    let x2: Array<Int64> = Nat128.create()
    SecP128R1Field.square(x1, x2)
    SecP128R1Field * x2, x1, x2
    let x4: Array<Int64> = Nat128.create()
    SecP128R1Field.squareN(x2, 2, x4)
    SecP128R1Field * x4, x2, x4
    let x8: Array<Int64> = Nat128.create()
    SecP128R1Field.squareN(x4, 4, x8)
    SecP128R1Field * x8, x4, x8
    let x10: Array<Int64> = x4
    SecP128R1Field.squareN(x8, 2, x10)
    SecP128R1Field * x10, x2, x10
    let x20: Array<Int64> = x2
    SecP128R1Field.squareN(x10, 10, x20)
    SecP128R1Field * x20, x10, x20
    let x30: Array<Int64> = x8
    SecP128R1Field.squareN(x20, 10, x30)
    SecP128R1Field * x30, x10, x30
    let x31: Array<Int64> = x10
    SecP128R1Field.square(x30, x31)
    SecP128R1Field * x31, x1, x31
    let t1: Array<Int64> = x31
    SecP128R1Field.squareN(t1, 95, t1)
    let t2: Array<Int64> = x30
    SecP128R1Field.square(t1, t2)
    return (if(Nat128.eq(x1, t2)) { SecP128R1FieldElement(t1) } else { null })
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (!(other instanceof SecP128R1FieldElement)) {
        return false
    }
    let o: SecP128R1FieldElement = (other as SecP128R1FieldElement)
    return Nat128.eq(x, o.x)
    }

    public func hashCode(): Int64 {
    return Q.hash() ^ Arrays.hashCode(x, 0, 4)
    }

}