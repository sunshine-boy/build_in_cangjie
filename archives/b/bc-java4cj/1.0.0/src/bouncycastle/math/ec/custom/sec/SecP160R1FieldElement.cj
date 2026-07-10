// SecP160R1FieldElement.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP160R1FieldElement
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::raw::Nat160
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use bouncycastle::util::encoders::Hex
use std::math

class SecP160R1FieldElement {

    public func isZero(): Bool {
    return Nat160.isZero(x)
    }

    public func isOne(): Bool {
    return Nat160.isOne(x)
    }

    public func testBitZero(): Bool {
    return Nat160.getBit(x, 0) == 1
    }

    public func toBigInteger(): BigInt {
    return Nat160.toBigInteger(x)
    }

    public func encodeTo(buf: Array<Int8>, off: Int64) {
    var i = 4
    while (i >= 0) {
        Pack.intToBigEndian(x[i], buf, off + ((4 - i) << 2))
        --i
    }
    }

    public func getEncodedLength(): Int64 {
    return 20
    }

    public func getFieldName(): String {
    return "SecP160R1Field"
    }

    public func getFieldSize(): Int64 {
    return 160
    }

    public func add(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat160.create()
    SecP160R1Field.append(x, ((SecP160R1FieldElement)b).x, z)
    return SecP160R1FieldElement(z)
    }

    public func addOne(): ECFieldElement {
    let z: Array<Int64> = Nat160.create()
    SecP160R1Field.addOne(x, z)
    return SecP160R1FieldElement(z)
    }

    public func subtract(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat160.create()
    SecP160R1Field - x, ((SecP160R1FieldElementb).x, z)
    return SecP160R1FieldElement(z)
    }

    public func multiply(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat160.create()
    SecP160R1Field * x, ((SecP160R1FieldElementb).x, z)
    return SecP160R1FieldElement(z)
    }

    public func divide(b: ECFieldElement): ECFieldElement {
    //        return multiply(b.invert());
    let z: Array<Int64> = Nat160.create()
    SecP160R1Field.inv(((SecP160R1FieldElement)b).x, z)
    SecP160R1Field * z, x, z
    return SecP160R1FieldElement(z)
    }

    public func negate(): ECFieldElement {
    let z: Array<Int64> = Nat160.create()
    SecP160R1Field.negate(x, z)
    return SecP160R1FieldElement(z)
    }

    public func square(): ECFieldElement {
    let z: Array<Int64> = Nat160.create()
    SecP160R1Field.square(x, z)
    return SecP160R1FieldElement(z)
    }

    public func invert(): ECFieldElement {
    //        return new SecP160R1FieldElement(toBigInteger().modInverse(Q));
    let z: Array<Int64> = Nat160.create()
    SecP160R1Field.inv(x, z)
    return SecP160R1FieldElement(z)
    }

    public func sqrt(): ECFieldElement {
    // * Raise this element to the exponent 2^158 - 2^29
         *
         * Breaking up the exponent's binary representation into "repunits", we get:
         *     { 129 1s } { 29 0s }
         *
         * Therefore we need an addition chain containing 129 (the length of the repunit) We use:
         *     1, 2, 4, 8, 16, 32, 64, 128, [129]
    // int[] x1 = this.x;
    if (Nat160.isZero(x1) || Nat160.isOne(x1)) {
        return this
    }
    let x2: Array<Int64> = Nat160.create()
    SecP160R1Field.square(x1, x2)
    SecP160R1Field * x2, x1, x2
    let x4: Array<Int64> = Nat160.create()
    SecP160R1Field.squareN(x2, 2, x4)
    SecP160R1Field * x4, x2, x4
    let x8: Array<Int64> = x2
    SecP160R1Field.squareN(x4, 4, x8)
    SecP160R1Field * x8, x4, x8
    let x16: Array<Int64> = x4
    SecP160R1Field.squareN(x8, 8, x16)
    SecP160R1Field * x16, x8, x16
    let x32: Array<Int64> = x8
    SecP160R1Field.squareN(x16, 16, x32)
    SecP160R1Field * x32, x16, x32
    let x64: Array<Int64> = x16
    SecP160R1Field.squareN(x32, 32, x64)
    SecP160R1Field * x64, x32, x64
    let x128: Array<Int64> = x32
    SecP160R1Field.squareN(x64, 64, x128)
    SecP160R1Field * x128, x64, x128
    let x129: Array<Int64> = x64
    SecP160R1Field.square(x128, x129)
    SecP160R1Field * x129, x1, x129
    let t1: Array<Int64> = x129
    SecP160R1Field.squareN(t1, 29, t1)
    let t2: Array<Int64> = x128
    SecP160R1Field.square(t1, t2)
    return (if(Nat160.eq(x1, t2)) { SecP160R1FieldElement(t1) } else { null })
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (!(other instanceof SecP160R1FieldElement)) {
        return false
    }
    let o: SecP160R1FieldElement = (other as SecP160R1FieldElement)
    return Nat160.eq(x, o.x)
    }

    public func hashCode(): Int64 {
    return Q.hash() ^ Arrays.hashCode(x, 0, 5)
    }

}