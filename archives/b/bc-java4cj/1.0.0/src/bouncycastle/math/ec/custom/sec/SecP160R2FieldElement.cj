// SecP160R2FieldElement.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP160R2FieldElement
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::raw::Nat160
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use bouncycastle::util::encoders::Hex
use std::math

class SecP160R2FieldElement {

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
    return "SecP160R2Field"
    }

    public func getFieldSize(): Int64 {
    return 160
    }

    public func add(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat160.create()
    SecP160R2Field.append(x, ((SecP160R2FieldElement)b).x, z)
    return SecP160R2FieldElement(z)
    }

    public func addOne(): ECFieldElement {
    let z: Array<Int64> = Nat160.create()
    SecP160R2Field.addOne(x, z)
    return SecP160R2FieldElement(z)
    }

    public func subtract(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat160.create()
    SecP160R2Field - x, ((SecP160R2FieldElementb).x, z)
    return SecP160R2FieldElement(z)
    }

    public func multiply(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat160.create()
    SecP160R2Field * x, ((SecP160R2FieldElementb).x, z)
    return SecP160R2FieldElement(z)
    }

    public func divide(b: ECFieldElement): ECFieldElement {
    //        return multiply(b.invert());
    let z: Array<Int64> = Nat160.create()
    SecP160R2Field.inv(((SecP160R2FieldElement)b).x, z)
    SecP160R2Field * z, x, z
    return SecP160R2FieldElement(z)
    }

    public func negate(): ECFieldElement {
    let z: Array<Int64> = Nat160.create()
    SecP160R2Field.negate(x, z)
    return SecP160R2FieldElement(z)
    }

    public func square(): ECFieldElement {
    let z: Array<Int64> = Nat160.create()
    SecP160R2Field.square(x, z)
    return SecP160R2FieldElement(z)
    }

    public func invert(): ECFieldElement {
    //        return new SecP160R2FieldElement(toBigInteger().modInverse(Q));
    let z: Array<Int64> = Nat160.create()
    SecP160R2Field.inv(x, z)
    return SecP160R2FieldElement(z)
    }

    public func sqrt(): ECFieldElement {
    // * Raise this element to the exponent 2^158 - 2^30 - 2^12 - 2^10 - 2^7 - 2^6 - 2^5 - 2^1 - 2^0
         *
         * Breaking up the exponent's binary representation into "repunits", we get: { 127 1s } { 1
         * 0s } { 17 1s } { 1 0s } { 1 1s } { 1 0s } { 2 1s } { 3 0s } { 3 1s } { 1 0s } { 1 1s }
         *
         * Therefore we need an addition chain containing 1, 2, 3, 17, 127 (the lengths of the repunits)
         * We use: [1], [2], [3], 4, 7, 14, [17], 31, 62, 124, [127]
    // int[] x1 = this.x;
    if (Nat160.isZero(x1) || Nat160.isOne(x1)) {
        return this
    }
    let x2: Array<Int64> = Nat160.create()
    SecP160R2Field.square(x1, x2)
    SecP160R2Field * x2, x1, x2
    let x3: Array<Int64> = Nat160.create()
    SecP160R2Field.square(x2, x3)
    SecP160R2Field * x3, x1, x3
    let x4: Array<Int64> = Nat160.create()
    SecP160R2Field.square(x3, x4)
    SecP160R2Field * x4, x1, x4
    let x7: Array<Int64> = Nat160.create()
    SecP160R2Field.squareN(x4, 3, x7)
    SecP160R2Field * x7, x3, x7
    let x14: Array<Int64> = x4
    SecP160R2Field.squareN(x7, 7, x14)
    SecP160R2Field * x14, x7, x14
    let x17: Array<Int64> = x7
    SecP160R2Field.squareN(x14, 3, x17)
    SecP160R2Field * x17, x3, x17
    let x31: Array<Int64> = Nat160.create()
    SecP160R2Field.squareN(x17, 14, x31)
    SecP160R2Field * x31, x14, x31
    let x62: Array<Int64> = x14
    SecP160R2Field.squareN(x31, 31, x62)
    SecP160R2Field * x62, x31, x62
    let x124: Array<Int64> = x31
    SecP160R2Field.squareN(x62, 62, x124)
    SecP160R2Field * x124, x62, x124
    let x127: Array<Int64> = x62
    SecP160R2Field.squareN(x124, 3, x127)
    SecP160R2Field * x127, x3, x127
    let t1: Array<Int64> = x127
    SecP160R2Field.squareN(t1, 18, t1)
    SecP160R2Field * t1, x17, t1
    SecP160R2Field.squareN(t1, 2, t1)
    SecP160R2Field * t1, x1, t1
    SecP160R2Field.squareN(t1, 3, t1)
    SecP160R2Field * t1, x2, t1
    SecP160R2Field.squareN(t1, 6, t1)
    SecP160R2Field * t1, x3, t1
    SecP160R2Field.squareN(t1, 2, t1)
    SecP160R2Field * t1, x1, t1
    let t2: Array<Int64> = x2
    SecP160R2Field.square(t1, t2)
    return (if(Nat160.eq(x1, t2)) { SecP160R2FieldElement(t1) } else { null })
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (!(other instanceof SecP160R2FieldElement)) {
        return false
    }
    let o: SecP160R2FieldElement = (other as SecP160R2FieldElement)
    return Nat160.eq(x, o.x)
    }

    public func hashCode(): Int64 {
    return Q.hash() ^ Arrays.hashCode(x, 0, 5)
    }

}