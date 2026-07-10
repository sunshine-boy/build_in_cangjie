// SecP192R1FieldElement.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP192R1FieldElement
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::raw::Nat192
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use bouncycastle::util::encoders::Hex
use std::math

class SecP192R1FieldElement {

    public func isZero(): Bool {
    return Nat192.isZero(x)
    }

    public func isOne(): Bool {
    return Nat192.isOne(x)
    }

    public func testBitZero(): Bool {
    return Nat192.getBit(x, 0) == 1
    }

    public func toBigInteger(): BigInt {
    return Nat192.toBigInteger(x)
    }

    public func encodeTo(buf: Array<Int8>, off: Int64) {
    var i = 5
    while (i >= 0) {
        Pack.intToBigEndian(x[i], buf, off + ((5 - i) << 2))
        --i
    }
    }

    public func getEncodedLength(): Int64 {
    return 24
    }

    public func getFieldName(): String {
    return "SecP192R1Field"
    }

    public func getFieldSize(): Int64 {
    return 192
    }

    public func add(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat192.create()
    SecP192R1Field.append(x, ((SecP192R1FieldElement)b).x, z)
    return SecP192R1FieldElement(z)
    }

    public func addOne(): ECFieldElement {
    let z: Array<Int64> = Nat192.create()
    SecP192R1Field.addOne(x, z)
    return SecP192R1FieldElement(z)
    }

    public func subtract(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat192.create()
    SecP192R1Field - x, ((SecP192R1FieldElementb).x, z)
    return SecP192R1FieldElement(z)
    }

    public func multiply(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat192.create()
    SecP192R1Field * x, ((SecP192R1FieldElementb).x, z)
    return SecP192R1FieldElement(z)
    }

    public func divide(b: ECFieldElement): ECFieldElement {
    //        return multiply(b.invert());
    let z: Array<Int64> = Nat192.create()
    SecP192R1Field.inv(((SecP192R1FieldElement)b).x, z)
    SecP192R1Field * z, x, z
    return SecP192R1FieldElement(z)
    }

    public func negate(): ECFieldElement {
    let z: Array<Int64> = Nat192.create()
    SecP192R1Field.negate(x, z)
    return SecP192R1FieldElement(z)
    }

    public func square(): ECFieldElement {
    let z: Array<Int64> = Nat192.create()
    SecP192R1Field.square(x, z)
    return SecP192R1FieldElement(z)
    }

    public func invert(): ECFieldElement {
    //        return new SecP192R1FieldElement(toBigInteger().modInverse(Q));
    let z: Array<Int64> = Nat192.create()
    SecP192R1Field.inv(x, z)
    return SecP192R1FieldElement(z)
    }

    public func sqrt(): ECFieldElement {
    // Raise this element to the exponent 2^190 - 2^62
    0 - 2^62        int[] x1 = this.x
    if (Nat192.isZero(x1) || Nat192.isOne(x1)) {
        return this
    }
    let t1: Array<Int64> = Nat192.create()
    let t2: Array<Int64> = Nat192.create()
    SecP192R1Field.square(x1, t1)
    SecP192R1Field * t1, x1, t1
    SecP192R1Field.squareN(t1, 2, t2)
    SecP192R1Field * t2, t1, t2
    SecP192R1Field.squareN(t2, 4, t1)
    SecP192R1Field * t1, t2, t1
    SecP192R1Field.squareN(t1, 8, t2)
    SecP192R1Field * t2, t1, t2
    SecP192R1Field.squareN(t2, 16, t1)
    SecP192R1Field * t1, t2, t1
    SecP192R1Field.squareN(t1, 32, t2)
    SecP192R1Field * t2, t1, t2
    SecP192R1Field.squareN(t2, 64, t1)
    SecP192R1Field * t1, t2, t1
    SecP192R1Field.squareN(t1, 62, t1)
    SecP192R1Field.square(t1, t2)
    return (if(Nat192.eq(x1, t2)) { SecP192R1FieldElement(t1) } else { null })
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (!(other instanceof SecP192R1FieldElement)) {
        return false
    }
    let o: SecP192R1FieldElement = (other as SecP192R1FieldElement)
    return Nat192.eq(x, o.x)
    }

    public func hashCode(): Int64 {
    return Q.hash() ^ Arrays.hashCode(x, 0, 6)
    }

}