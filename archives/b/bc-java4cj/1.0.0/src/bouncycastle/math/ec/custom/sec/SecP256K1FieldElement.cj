// SecP256K1FieldElement.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP256K1FieldElement
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::raw::Nat256
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use bouncycastle::util::encoders::Hex
use std::math

class SecP256K1FieldElement {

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
    return "SecP256K1Field"
    }

    public func getFieldSize(): Int64 {
    return 256
    }

    public func add(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    SecP256K1Field.append(x, ((SecP256K1FieldElement)b).x, z)
    return SecP256K1FieldElement(z)
    }

    public func addOne(): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    SecP256K1Field.addOne(x, z)
    return SecP256K1FieldElement(z)
    }

    public func subtract(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    SecP256K1Field - x, ((SecP256K1FieldElementb).x, z)
    return SecP256K1FieldElement(z)
    }

    public func multiply(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    SecP256K1Field * x, ((SecP256K1FieldElementb).x, z)
    return SecP256K1FieldElement(z)
    }

    public func divide(b: ECFieldElement): ECFieldElement {
    //        return multiply(b.invert());
    let z: Array<Int64> = Nat256.create()
    SecP256K1Field.inv(((SecP256K1FieldElement)b).x, z)
    SecP256K1Field * z, x, z
    return SecP256K1FieldElement(z)
    }

    public func negate(): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    SecP256K1Field.negate(x, z)
    return SecP256K1FieldElement(z)
    }

    public func square(): ECFieldElement {
    let z: Array<Int64> = Nat256.create()
    SecP256K1Field.square(x, z)
    return SecP256K1FieldElement(z)
    }

    public func invert(): ECFieldElement {
    //        return new SecP256K1FieldElement(toBigInteger().modInverse(Q));
    let z: Array<Int64> = Nat256.create()
    SecP256K1Field.inv(x, z)
    return SecP256K1FieldElement(z)
    }

    public func sqrt(): ECFieldElement {
    // * Raise this element to the exponent 2^254 - 2^30 - 2^7 - 2^6 - 2^5 - 2^4 - 2^2
         *
         * Breaking up the exponent's binary representation into "repunits", we get:
         * { 223 1s } { 1 0s } { 22 1s } { 4 0s } { 2 1s } { 2 0s }
         *
         * Therefore we need an addition chain containing 2, 22, 223 (the lengths of the repunits)
         * We use: 1, [2], 3, 6, 9, 11, [22], 44, 88, 176, 220, [223]
    // int[] x1 = this.x;
    if (Nat256.isZero(x1) || Nat256.isOne(x1)) {
        return this
    }
    let tt0: Array<Int64> = Nat256.createExt()
    let x2: Array<Int64> = Nat256.create()
    SecP256K1Field.square(x1, x2, tt0)
    SecP256K1Field * x2, x1, x2, tt0
    let x3: Array<Int64> = Nat256.create()
    SecP256K1Field.square(x2, x3, tt0)
    SecP256K1Field * x3, x1, x3, tt0
    let x6: Array<Int64> = Nat256.create()
    SecP256K1Field.squareN(x3, 3, x6, tt0)
    SecP256K1Field * x6, x3, x6, tt0
    let x9: Array<Int64> = x6
    SecP256K1Field.squareN(x6, 3, x9, tt0)
    SecP256K1Field * x9, x3, x9, tt0
    let x11: Array<Int64> = x9
    SecP256K1Field.squareN(x9, 2, x11, tt0)
    SecP256K1Field * x11, x2, x11, tt0
    let x22: Array<Int64> = Nat256.create()
    SecP256K1Field.squareN(x11, 11, x22, tt0)
    SecP256K1Field * x22, x11, x22, tt0
    let x44: Array<Int64> = x11
    SecP256K1Field.squareN(x22, 22, x44, tt0)
    SecP256K1Field * x44, x22, x44, tt0
    let x88: Array<Int64> = Nat256.create()
    SecP256K1Field.squareN(x44, 44, x88, tt0)
    SecP256K1Field * x88, x44, x88, tt0
    let x176: Array<Int64> = Nat256.create()
    SecP256K1Field.squareN(x88, 88, x176, tt0)
    SecP256K1Field * x176, x88, x176, tt0
    let x220: Array<Int64> = x88
    SecP256K1Field.squareN(x176, 44, x220, tt0)
    SecP256K1Field * x220, x44, x220, tt0
    let x223: Array<Int64> = x44
    SecP256K1Field.squareN(x220, 3, x223, tt0)
    SecP256K1Field * x223, x3, x223, tt0
    let t1: Array<Int64> = x223
    SecP256K1Field.squareN(t1, 23, t1, tt0)
    SecP256K1Field * t1, x22, t1, tt0
    SecP256K1Field.squareN(t1, 6, t1, tt0)
    SecP256K1Field * t1, x2, t1, tt0
    SecP256K1Field.squareN(t1, 2, t1, tt0)
    let t2: Array<Int64> = x2
    SecP256K1Field.square(t1, t2, tt0)
    return (if(Nat256.eq(x1, t2)) { SecP256K1FieldElement(t1) } else { null })
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (!(other instanceof SecP256K1FieldElement)) {
        return false
    }
    let o: SecP256K1FieldElement = (other as SecP256K1FieldElement)
    return Nat256.eq(x, o.x)
    }

    public func hashCode(): Int64 {
    return Q.hash() ^ Arrays.hashCode(x, 0, 8)
    }

}