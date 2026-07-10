// SecP521R1FieldElement.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP521R1FieldElement
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::raw::Nat
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use bouncycastle::util::encoders::Hex
use std::math

class SecP521R1FieldElement {

    public func isZero(): Bool {
    return Nat.isZero(17, x)
    }

    public func isOne(): Bool {
    return Nat.isOne(17, x)
    }

    public func testBitZero(): Bool {
    return Nat.getBit(x, 0) == 1
    }

    public func toBigInteger(): BigInt {
    return Nat.toBigInteger(17, x)
    }

    public func encodeTo(buf: Array<Int8>, off: Int64) {
    Pack.intToBigEndian_Low(x[16], buf, off, 2)
    off += 2
    var i = 15
    while (i >= 0) {
        Pack.intToBigEndian(x[i], buf, off + ((15 - i) << 2))
        --i
    }
    }

    public func getEncodedLength(): Int64 {
    return 66
    }

    public func getFieldName(): String {
    return "SecP521R1Field"
    }

    public func getFieldSize(): Int64 {
    return 521
    }

    public func add(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat.create(17)
    SecP521R1Field.append(x, ((SecP521R1FieldElement)b).x, z)
    return SecP521R1FieldElement(z)
    }

    public func addOne(): ECFieldElement {
    let z: Array<Int64> = Nat.create(17)
    SecP521R1Field.addOne(x, z)
    return SecP521R1FieldElement(z)
    }

    public func subtract(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat.create(17)
    SecP521R1Field - x, ((SecP521R1FieldElementb).x, z)
    return SecP521R1FieldElement(z)
    }

    public func multiply(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat.create(17)
    SecP521R1Field * x, ((SecP521R1FieldElementb).x, z)
    return SecP521R1FieldElement(z)
    }

    public func divide(b: ECFieldElement): ECFieldElement {
    //        return multiply(b.invert());
    let z: Array<Int64> = Nat.create(17)
    SecP521R1Field.inv(((SecP521R1FieldElement)b).x, z)
    SecP521R1Field * z, x, z
    return SecP521R1FieldElement(z)
    }

    public func negate(): ECFieldElement {
    let z: Array<Int64> = Nat.create(17)
    SecP521R1Field.negate(x, z)
    return SecP521R1FieldElement(z)
    }

    public func square(): ECFieldElement {
    let z: Array<Int64> = Nat.create(17)
    SecP521R1Field.square(x, z)
    return SecP521R1FieldElement(z)
    }

    public func invert(): ECFieldElement {
    //        return new SecP521R1FieldElement(toBigInteger().modInverse(Q));
    let z: Array<Int64> = Nat.create(17)
    SecP521R1Field.inv(x, z)
    return SecP521R1FieldElement(z)
    }

    public func sqrt(): ECFieldElement {
    // Raise this element to the exponent 2^519
    nt 2^519        int[] x1 = this.x
    if (Nat.isZero(17, x1) || Nat.isOne(17, x1)) {
        return this
    }
    let tt0: Array<Int64> = Nat.create(33)
    let t1: Array<Int64> = Nat.create(17)
    let t2: Array<Int64> = Nat.create(17)
    SecP521R1Field.squareN(x1, 519, t1, tt0)
    SecP521R1Field.square(t1, t2, tt0)
    return (if(Nat.eq(17, x1, t2)) { SecP521R1FieldElement(t1) } else { null })
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (!(other instanceof SecP521R1FieldElement)) {
        return false
    }
    let o: SecP521R1FieldElement = (other as SecP521R1FieldElement)
    return Nat.eq(17, x, o.x)
    }

    public func hashCode(): Int64 {
    return Q.hash() ^ Arrays.hashCode(x, 0, 17)
    }

}