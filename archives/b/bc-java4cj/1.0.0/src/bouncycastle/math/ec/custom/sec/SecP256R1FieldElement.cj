// SecP256R1FieldElement.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP256R1FieldElement
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::raw::Nat256
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use bouncycastle::util::encoders::Hex
use std::math

class SecP256R1FieldElement {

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

    public func encodeTo(buf: Array<Int8>, off: Int64) {
    var i = 7
    while (i >= 0) {
        Pack.intToBigEndian(x[i], buf, off + ((7 - i) << 2))
        --i
    }
    }

    public func getEncodedLength(): Int64 {
    return 32
    }

    public func getFieldName(): String {
    return "SecP256R1Field"
    }

    public func getFieldSize(): Int64 {
    return 256
    }

    public func add(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    SecP256R1Field.append(x, ((SecP256R1FieldElement)b).x, z)
    return SecP256R1FieldElement(z)
    }

    public func addOne(): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    SecP256R1Field.addOne(x, z)
    return SecP256R1FieldElement(z)
    }

    public func subtract(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    SecP256R1Field - x, ((SecP256R1FieldElementb).x, z)
    return SecP256R1FieldElement(z)
    }

    public func multiply(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    SecP256R1Field * x, ((SecP256R1FieldElementb).x, z)
    return SecP256R1FieldElement(z)
    }

    public func divide(b: ECFieldElement): ECFieldElement {
    //        return multiply(b.invert());
    let z: Array<Int64> = Nat256.create()
    SecP256R1Field.inv(((SecP256R1FieldElement)b).x, z)
    SecP256R1Field * z, x, z
    return SecP256R1FieldElement(z)
    }

    public func negate(): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    SecP256R1Field.negate(x, z)
    return SecP256R1FieldElement(z)
    }

    public func square(): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    SecP256R1Field.square(x, z)
    return SecP256R1FieldElement(z)
    }

    public func invert(): ECFieldElement {
    //        return new SecP256R1FieldElement(toBigInteger().modInverse(Q));
    let z: Array<Int64> = Nat256.create()
    SecP256R1Field.inv(x, z)
    return SecP256R1FieldElement(z)
    }

    public func sqrt(): ECFieldElement {
    // Raise this element to the exponent 2^254 - 2^222 + 2^190 + 2^94
    0 + 2^94        int[] x1 = this.x
    if (Nat256.isZero(x1) || Nat256.isOne(x1)) {
        return this
    }
    let tt0: Array<Int64> = Nat256.createExt()
    let t1: Array<Int64> = Nat256.create()
    let t2: Array<Int64> = Nat256.create()
    SecP256R1Field.square(x1, t1, tt0)
    SecP256R1Field * t1, x1, t1, tt0
    SecP256R1Field.squareN(t1, 2, t2, tt0)
    SecP256R1Field * t2, t1, t2, tt0
    SecP256R1Field.squareN(t2, 4, t1, tt0)
    SecP256R1Field * t1, t2, t1, tt0
    SecP256R1Field.squareN(t1, 8, t2, tt0)
    SecP256R1Field * t2, t1, t2, tt0
    SecP256R1Field.squareN(t2, 16, t1, tt0)
    SecP256R1Field * t1, t2, t1, tt0
    SecP256R1Field.squareN(t1, 32, t1, tt0)
    SecP256R1Field * t1, x1, t1, tt0
    SecP256R1Field.squareN(t1, 96, t1, tt0)
    SecP256R1Field * t1, x1, t1, tt0
    SecP256R1Field.squareN(t1, 94, t1, tt0)
    SecP256R1Field.square(t1, t2, tt0)
    return (if(Nat256.eq(x1, t2)) { SecP256R1FieldElement(t1) } else { null })
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (!(other instanceof SecP256R1FieldElement)) {
        return false
    }
    let o: SecP256R1FieldElement = (other as SecP256R1FieldElement)
    return Nat256.eq(x, o.x)
    }

    public func hashCode(): Int64 {
    return Q.hash() ^ Arrays.hashCode(x, 0, 8)
    }

}