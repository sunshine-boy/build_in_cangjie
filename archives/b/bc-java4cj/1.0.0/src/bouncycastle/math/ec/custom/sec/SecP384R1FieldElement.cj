// SecP384R1FieldElement.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP384R1FieldElement
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::raw::Nat
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use bouncycastle::util::encoders::Hex
use std::math

class SecP384R1FieldElement {

    public func isZero(): Bool {
    return Nat.isZero(12, x)
    }

    public func isOne(): Bool {
    return Nat.isOne(12, x)
    }

    public func testBitZero(): Bool {
    return Nat.getBit(x, 0) == 1
    }

    public func toBigInteger(): BigInt {
    return Nat.toBigInteger(12, x)
    }

    public func encodeTo(buf: Array<Int8>, off: Int64) {
    var i = 11
    while (i >= 0) {
        Pack.intToBigEndian(x[i], buf, off + ((11 - i) << 2))
        --i
    }
    }

    public func getEncodedLength(): Int64 {
    return 48
    }

    public func getFieldName(): String {
    return "SecP384R1Field"
    }

    public func getFieldSize(): Int64 {
    return 384
    }

    public func add(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat.create(12)
    SecP384R1Field.append(x, ((SecP384R1FieldElement)b).x, z)
    return SecP384R1FieldElement(z)
    }

    public func addOne(): ECFieldElement {
    let z: Array<Int64> = Nat.create(12)
    SecP384R1Field.addOne(x, z)
    return SecP384R1FieldElement(z)
    }

    public func subtract(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat.create(12)
    SecP384R1Field - x, ((SecP384R1FieldElementb).x, z)
    return SecP384R1FieldElement(z)
    }

    public func multiply(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat.create(12)
    SecP384R1Field * x, ((SecP384R1FieldElementb).x, z)
    return SecP384R1FieldElement(z)
    }

    public func divide(b: ECFieldElement): ECFieldElement {
    //        return multiply(b.invert());
    let z: Array<Int64> = Nat.create(12)
    SecP384R1Field.inv(((SecP384R1FieldElement)b).x, z)
    SecP384R1Field * z, x, z
    return SecP384R1FieldElement(z)
    }

    public func negate(): ECFieldElement {
    let z: Array<Int64> = Nat.create(12)
    SecP384R1Field.negate(x, z)
    return SecP384R1FieldElement(z)
    }

    public func square(): ECFieldElement {
    let z: Array<Int64> = Nat.create(12)
    SecP384R1Field.square(x, z)
    return SecP384R1FieldElement(z)
    }

    public func invert(): ECFieldElement {
    //        return new SecP384R1FieldElement(toBigInteger().modInverse(Q));
    let z: Array<Int64> = Nat.create(12)
    SecP384R1Field.inv(x, z)
    return SecP384R1FieldElement(z)
    }

    public func sqrt(): ECFieldElement {
    // Raise this element to the exponent 2^382 - 2^126 - 2^94 + 2^30
    4 + 2^30        int[] x1 = this.x
    if (Nat.isZero(12, x1) || Nat.isOne(12, x1)) {
        return this
    }
    let tt0: Array<Int64> = Nat.create(24)
    let t1: Array<Int64> = Nat.create(12)
    let t2: Array<Int64> = Nat.create(12)
    let t3: Array<Int64> = Nat.create(12)
    let t4: Array<Int64> = Nat.create(12)
    SecP384R1Field.square(x1, t1, tt0)
    SecP384R1Field * t1, x1, t1, tt0
    SecP384R1Field.squareN(t1, 2, t2, tt0)
    SecP384R1Field * t2, t1, t2, tt0
    SecP384R1Field.square(t2, t2, tt0)
    SecP384R1Field * t2, x1, t2, tt0
    SecP384R1Field.squareN(t2, 5, t3, tt0)
    SecP384R1Field * t3, t2, t3, tt0
    SecP384R1Field.squareN(t3, 5, t4, tt0)
    SecP384R1Field * t4, t2, t4, tt0
    SecP384R1Field.squareN(t4, 15, t2, tt0)
    SecP384R1Field * t2, t4, t2, tt0
    SecP384R1Field.squareN(t2, 2, t3, tt0)
    SecP384R1Field * t1, t3, t1, tt0
    SecP384R1Field.squareN(t3, 28, t3, tt0)
    SecP384R1Field * t2, t3, t2, tt0
    SecP384R1Field.squareN(t2, 60, t3, tt0)
    SecP384R1Field * t3, t2, t3, tt0
    let r: Array<Int64> = t2
    SecP384R1Field.squareN(t3, 120, r, tt0)
    SecP384R1Field * r, t3, r, tt0
    SecP384R1Field.squareN(r, 15, r, tt0)
    SecP384R1Field * r, t4, r, tt0
    SecP384R1Field.squareN(r, 33, r, tt0)
    SecP384R1Field * r, t1, r, tt0
    SecP384R1Field.squareN(r, 64, r, tt0)
    SecP384R1Field * r, x1, r, tt0
    SecP384R1Field.squareN(r, 30, t1, tt0)
    SecP384R1Field.square(t1, t2, tt0)
    return (if(Nat.eq(12, x1, t2)) { SecP384R1FieldElement(t1) } else { null })
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (!(other instanceof SecP384R1FieldElement)) {
        return false
    }
    let o: SecP384R1FieldElement = (other as SecP384R1FieldElement)
    return Nat.eq(12, x, o.x)
    }

    public func hashCode(): Int64 {
    return Q.hash() ^ Arrays.hashCode(x, 0, 12)
    }

}