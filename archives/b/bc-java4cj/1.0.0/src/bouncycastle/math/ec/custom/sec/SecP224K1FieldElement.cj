// SecP224K1FieldElement.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP224K1FieldElement
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::raw::Nat224
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use bouncycastle::util::encoders::Hex
use std::math

class SecP224K1FieldElement {

    public func isZero(): Bool {
    return Nat224.isZero(x)
    }

    public func isOne(): Bool {
    return Nat224.isOne(x)
    }

    public func testBitZero(): Bool {
    return Nat224.getBit(x, 0) == 1
    }

    public func toBigInteger(): BigInt {
    return Nat224.toBigInteger(x)
    }

    public func encodeTo(buf: Array<Int8>, off: Int64) {
    var i = 6
    while (i >= 0) {
        Pack.intToBigEndian(x[i], buf, off + ((6 - i) << 2))
        --i
    }
    }

    public func getEncodedLength(): Int64 {
    return 28
    }

    public func getFieldName(): String {
    return "SecP224K1Field"
    }

    public func getFieldSize(): Int64 {
    return 224
    }

    public func add(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat224.create()
    SecP224K1Field.append(x, ((SecP224K1FieldElement)b).x, z)
    return SecP224K1FieldElement(z)
    }

    public func addOne(): ECFieldElement {
    let z: Array<Int64> = Nat224.create()
    SecP224K1Field.addOne(x, z)
    return SecP224K1FieldElement(z)
    }

    public func subtract(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat224.create()
    SecP224K1Field - x, ((SecP224K1FieldElementb).x, z)
    return SecP224K1FieldElement(z)
    }

    public func multiply(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat224.create()
    SecP224K1Field * x, ((SecP224K1FieldElementb).x, z)
    return SecP224K1FieldElement(z)
    }

    public func divide(b: ECFieldElement): ECFieldElement {
    //        return multiply(b.invert());
    let z: Array<Int64> = Nat224.create()
    SecP224K1Field.inv(((SecP224K1FieldElement)b).x, z)
    SecP224K1Field * z, x, z
    return SecP224K1FieldElement(z)
    }

    public func negate(): ECFieldElement {
    let z: Array<Int64> = Nat224.create()
    SecP224K1Field.negate(x, z)
    return SecP224K1FieldElement(z)
    }

    public func square(): ECFieldElement {
    let z: Array<Int64> = Nat224.create()
    SecP224K1Field.square(x, z)
    return SecP224K1FieldElement(z)
    }

    public func invert(): ECFieldElement {
    //        return new SecP224K1FieldElement(toBigInteger().modInverse(Q));
    let z: Array<Int64> = Nat224.create()
    SecP224K1Field.inv(x, z)
    return SecP224K1FieldElement(z)
    }

    public func sqrt(): ECFieldElement {
    // * Q == 8m + 5, so we use Pocklington's method for this case.
         *
         * First, raise this element to the exponent 2^221 - 2^29 - 2^9 - 2^8 - 2^6 - 2^4 - 2^1 (i.e. m + 1)
         *
         * Breaking up the exponent's binary representation into "repunits", we get:
         * { 191 1s } { 1 0s } { 19 1s } { 2 0s } { 1 1s } { 1 0s } { 1 1s } { 1 0s } { 3 1s } { 1 0s }
         *
         * Therefore we need an addition chain containing 1, 3, 19, 191 (the lengths of the repunits)
         * We use: [1], 2, [3], 4, 8, 11, [19], 23, 42, 84, 107, [191]
    // int[] x1 = this.x;
    if (Nat224.isZero(x1) || Nat224.isOne(x1)) {
        return this
    }
    let x2: Array<Int64> = Nat224.create()
    SecP224K1Field.square(x1, x2)
    SecP224K1Field * x2, x1, x2
    let x3: Array<Int64> = x2
    SecP224K1Field.square(x2, x3)
    SecP224K1Field * x3, x1, x3
    let x4: Array<Int64> = Nat224.create()
    SecP224K1Field.square(x3, x4)
    SecP224K1Field * x4, x1, x4
    let x8: Array<Int64> = Nat224.create()
    SecP224K1Field.squareN(x4, 4, x8)
    SecP224K1Field * x8, x4, x8
    let x11: Array<Int64> = Nat224.create()
    SecP224K1Field.squareN(x8, 3, x11)
    SecP224K1Field * x11, x3, x11
    let x19: Array<Int64> = x11
    SecP224K1Field.squareN(x11, 8, x19)
    SecP224K1Field * x19, x8, x19
    let x23: Array<Int64> = x8
    SecP224K1Field.squareN(x19, 4, x23)
    SecP224K1Field * x23, x4, x23
    let x42: Array<Int64> = x4
    SecP224K1Field.squareN(x23, 19, x42)
    SecP224K1Field * x42, x19, x42
    let x84: Array<Int64> = Nat224.create()
    SecP224K1Field.squareN(x42, 42, x84)
    SecP224K1Field * x84, x42, x84
    let x107: Array<Int64> = x42
    SecP224K1Field.squareN(x84, 23, x107)
    SecP224K1Field * x107, x23, x107
    let x191: Array<Int64> = x23
    SecP224K1Field.squareN(x107, 84, x191)
    SecP224K1Field * x191, x84, x191
    let t1: Array<Int64> = x191
    SecP224K1Field.squareN(t1, 20, t1)
    SecP224K1Field * t1, x19, t1
    SecP224K1Field.squareN(t1, 3, t1)
    SecP224K1Field * t1, x1, t1
    SecP224K1Field.squareN(t1, 2, t1)
    SecP224K1Field * t1, x1, t1
    SecP224K1Field.squareN(t1, 4, t1)
    SecP224K1Field * t1, x3, t1
    SecP224K1Field.square(t1, t1)
    let t2: Array<Int64> = x84
    SecP224K1Field.square(t1, t2)
    if (Nat224.eq(x1, t2))        {
            return new SecP224K1FieldElement(t1) {
    }
    // * If the first guess is incorrect, we multiply by a precomputed power of 2 to get the second guess,
         * which is ((4x)^(m + 1))/2 mod Q
    // SecP224K1Field.multiply(t1, PRECOMP_POW2, t1);
    SecP224K1Field.square(t1, t2)
    if (Nat224.eq(x1, t2))        {
            return new SecP224K1FieldElement(t1) {
    }
    return null
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (!(other instanceof SecP224K1FieldElement)) {
        return false
    }
    let o: SecP224K1FieldElement = (other as SecP224K1FieldElement)
    return Nat224.eq(x, o.x)
    }

    public func hashCode(): Int64 {
    return Q.hash() ^ Arrays.hashCode(x, 0, 7)
    }

}