// SecP192K1FieldElement.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP192K1FieldElement
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::raw::Nat192
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use bouncycastle::util::encoders::Hex
use std::math

class SecP192K1FieldElement {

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
    return "SecP192K1Field"
    }

    public func getFieldSize(): Int64 {
    return 192
    }

    public func add(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat192.create()
    SecP192K1Field.append(x, ((SecP192K1FieldElement)b).x, z)
    return SecP192K1FieldElement(z)
    }

    public func addOne(): ECFieldElement {
    let z: Array<Int64> = Nat192.create()
    SecP192K1Field.addOne(x, z)
    return SecP192K1FieldElement(z)
    }

    public func subtract(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat192.create()
    SecP192K1Field - x, ((SecP192K1FieldElementb).x, z)
    return SecP192K1FieldElement(z)
    }

    public func multiply(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat192.create()
    SecP192K1Field * x, ((SecP192K1FieldElementb).x, z)
    return SecP192K1FieldElement(z)
    }

    public func divide(b: ECFieldElement): ECFieldElement {
    //        return multiply(b.invert());
    let z: Array<Int64> = Nat192.create()
    SecP192K1Field.inv(((SecP192K1FieldElement)b).x, z)
    SecP192K1Field * z, x, z
    return SecP192K1FieldElement(z)
    }

    public func negate(): ECFieldElement {
    let z: Array<Int64> = Nat192.create()
    SecP192K1Field.negate(x, z)
    return SecP192K1FieldElement(z)
    }

    public func square(): ECFieldElement {
    let z: Array<Int64> = Nat192.create()
    SecP192K1Field.square(x, z)
    return SecP192K1FieldElement(z)
    }

    public func invert(): ECFieldElement {
    //        return new SecP192K1FieldElement(toBigInteger().modInverse(Q));
    let z: Array<Int64> = Nat192.create()
    SecP192K1Field.inv(x, z)
    return SecP192K1FieldElement(z)
    }

    public func sqrt(): ECFieldElement {
    // * Raise this element to the exponent 2^190 - 2^30 - 2^10 - 2^6 - 2^5 - 2^4 - 2^1
         *
         * Breaking up the exponent's binary representation into "repunits", we get:
         * { 159 1s } { 1 0s } { 19 1s } { 1 0s } { 3 1s } { 3 0s } { 3 1s } { 1 0s }
         *
         * Therefore we need an addition chain containing 3, 19, 159 (the lengths of the repunits)
         * We use: 1, 2, [3], 6, 8, 16, [19], 35, 70, 140, [159]
    // int[] x1 = this.x;
    if (Nat192.isZero(x1) || Nat192.isOne(x1)) {
        return this
    }
    let x2: Array<Int64> = Nat192.create()
    SecP192K1Field.square(x1, x2)
    SecP192K1Field * x2, x1, x2
    let x3: Array<Int64> = Nat192.create()
    SecP192K1Field.square(x2, x3)
    SecP192K1Field * x3, x1, x3
    let x6: Array<Int64> = Nat192.create()
    SecP192K1Field.squareN(x3, 3, x6)
    SecP192K1Field * x6, x3, x6
    let x8: Array<Int64> = x6
    SecP192K1Field.squareN(x6, 2, x8)
    SecP192K1Field * x8, x2, x8
    let x16: Array<Int64> = x2
    SecP192K1Field.squareN(x8, 8, x16)
    SecP192K1Field * x16, x8, x16
    let x19: Array<Int64> = x8
    SecP192K1Field.squareN(x16, 3, x19)
    SecP192K1Field * x19, x3, x19
    let x35: Array<Int64> = Nat192.create()
    SecP192K1Field.squareN(x19, 16, x35)
    SecP192K1Field * x35, x16, x35
    let x70: Array<Int64> = x16
    SecP192K1Field.squareN(x35, 35, x70)
    SecP192K1Field * x70, x35, x70
    let x140: Array<Int64> = x35
    SecP192K1Field.squareN(x70, 70, x140)
    SecP192K1Field * x140, x70, x140
    let x159: Array<Int64> = x70
    SecP192K1Field.squareN(x140, 19, x159)
    SecP192K1Field * x159, x19, x159
    let t1: Array<Int64> = x159
    SecP192K1Field.squareN(t1, 20, t1)
    SecP192K1Field * t1, x19, t1
    SecP192K1Field.squareN(t1, 4, t1)
    SecP192K1Field * t1, x3, t1
    SecP192K1Field.squareN(t1, 6, t1)
    SecP192K1Field * t1, x3, t1
    SecP192K1Field.square(t1, t1)
    let t2: Array<Int64> = x3
    SecP192K1Field.square(t1, t2)
    return (if(Nat192.eq(x1, t2)) { SecP192K1FieldElement(t1) } else { null })
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (!(other instanceof SecP192K1FieldElement)) {
        return false
    }
    let o: SecP192K1FieldElement = (other as SecP192K1FieldElement)
    return Nat192.eq(x, o.x)
    }

    public func hashCode(): Int64 {
    return Q.hash() ^ Arrays.hashCode(x, 0, 6)
    }

}