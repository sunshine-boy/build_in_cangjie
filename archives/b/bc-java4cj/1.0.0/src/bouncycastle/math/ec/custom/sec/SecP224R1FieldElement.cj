// SecP224R1FieldElement.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP224R1FieldElement
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::raw::Mod
use bouncycastle::math::raw::Nat
use bouncycastle::math::raw::Nat224
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use bouncycastle::util::encoders::Hex
use std::math

class SecP224R1FieldElement {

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
    return "SecP224R1Field"
    }

    public func getFieldSize(): Int64 {
    return 224
    }

    public func add(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat224.create()
    SecP224R1Field.append(x, ((SecP224R1FieldElement)b).x, z)
    return SecP224R1FieldElement(z)
    }

    public func addOne(): ECFieldElement {
    let z: Array<Int64> = Nat224.create()
    SecP224R1Field.addOne(x, z)
    return SecP224R1FieldElement(z)
    }

    public func subtract(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat224.create()
    SecP224R1Field - x, ((SecP224R1FieldElementb).x, z)
    return SecP224R1FieldElement(z)
    }

    public func multiply(b: ECFieldElement): ECFieldElement {
    let z: Array<Int64> = Nat224.create()
    SecP224R1Field * x, ((SecP224R1FieldElementb).x, z)
    return SecP224R1FieldElement(z)
    }

    public func divide(b: ECFieldElement): ECFieldElement {
    //        return multiply(b.invert());
    let z: Array<Int64> = Nat224.create()
    SecP224R1Field.inv(((SecP224R1FieldElement)b).x, z)
    SecP224R1Field * z, x, z
    return SecP224R1FieldElement(z)
    }

    public func negate(): ECFieldElement {
    let z: Array<Int64> = Nat224.create()
    SecP224R1Field.negate(x, z)
    return SecP224R1FieldElement(z)
    }

    public func square(): ECFieldElement {
    let z: Array<Int64> = Nat224.create()
    SecP224R1Field.square(x, z)
    return SecP224R1FieldElement(z)
    }

    public func invert(): ECFieldElement {
    //        return new SecP224R1FieldElement(toBigInteger().modInverse(Q));
    let z: Array<Int64> = Nat224.create()
    SecP224R1Field.inv(x, z)
    return SecP224R1FieldElement(z)
    }

    public func sqrt(): ECFieldElement {
    let c: Array<Int64> = this.x
    if (Nat224.isZero(c) || Nat224.isOne(c)) {
        return this
    }
    let nc: Array<Int64> = Nat224.create()
    SecP224R1Field.negate(c, nc)
    let r: Array<Int64> = Mod.random(SecP224R1Field.P)
    let t: Array<Int64> = Nat224.create()
    if (!isSquare(c))        {
            return null;
        }        while (!trySqrt(nc, r, t))        {
            SecP224R1Field.addOne(r, r) {
    }
    SecP224R1Field.square(t, r)
    return (if(Nat224.eq(c, r)) { SecP224R1FieldElement(t) } else { null })
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (!(other instanceof SecP224R1FieldElement)) {
        return false
    }
    let o: SecP224R1FieldElement = (other as SecP224R1FieldElement)
    return Nat224.eq(x, o.x)
    }

    public func hashCode(): Int64 {
    return Q.hash() ^ Arrays.hashCode(x, 0, 7)
    }

    static public func isSquare(x: Array<Int64>): Bool {
    let t1: Array<Int64> = Nat224.create()
    let t2: Array<Int64> = Nat224.create()
    Nat224.copy(x, t1)
    for (i in 0..7) {
        Nat224.copy(t1, t2)
        SecP224R1Field.squareN(t1, 1 << i, t1)
        SecP224R1Field * t1, t2, t1
    }
    SecP224R1Field.squareN(t1, 95, t1)
    return Nat224.isOne(t1)
    }

    static public func RM(nc: Array<Int64>, d0: Array<Int64>, e0: Array<Int64>, d1: Array<Int64>, e1: Array<Int64>, f1: Array<Int64>, t: Array<Int64>) {
    SecP224R1Field * e1, e0, t
    SecP224R1Field * t, nc, t
    SecP224R1Field * d1, d0, f1
    SecP224R1Field.append(f1, t, f1)
    SecP224R1Field * d1, e0, t
    Nat224.copy(f1, d1)
    SecP224R1Field * e1, d0, e1
    SecP224R1Field.append(e1, t, e1)
    SecP224R1Field.square(e1, f1)
    SecP224R1Field * f1, nc, f1
    }

    static public func RP(nc: Array<Int64>, d1: Array<Int64>, e1: Array<Int64>, f1: Array<Int64>, t: Array<Int64>) {
    Nat224.copy(nc, f1)
    let d0: Array<Int64> = Nat224.create()
    let e0: Array<Int64> = Nat224.create()
    for (i in 0..7) {
        Nat224.copy(d1, d0)
        Nat224.copy(e1, e0)
        let j: Int64 = 1 << i
        while (--j >= 0)            {
                RS(d1, e1, f1, t) {
        }
        RM(nc, d0, e0, d1, e1, f1, t)
    }
    }

    static public func RS(d: Array<Int64>, e: Array<Int64>, f: Array<Int64>, t: Array<Int64>) {
    SecP224R1Field * e, d, e
    SecP224R1Field.twice(e, e)
    SecP224R1Field.square(d, t)
    SecP224R1Field.append(f, t, d)
    SecP224R1Field * f, t, f
    let c: Int64 = Nat.shiftUpBits(7, f, 2, 0)
    SecP224R1Field.reduce32(c, f)
    }

    static public func trySqrt(nc: Array<Int64>, r: Array<Int64>, t: Array<Int64>): Bool {
    let d1: Array<Int64> = Nat224.create()
    Nat224.copy(r, d1)
    let e1: Array<Int64> = Nat224.create()
    e1[0] = 1
    let f1: Array<Int64> = Nat224.create()
    RP(nc, d1, e1, f1, t)
    let d0: Array<Int64> = Nat224.create()
    let e0: Array<Int64> = Nat224.create()
    for (k in 0..96) {
        Nat224.copy(d1, d0)
        Nat224.copy(e1, e0)
        RS(d1, e1, f1, t)
        if (Nat224.isZero(d1))            {
                SecP224R1Field.inv(e0, t);
                SecP224R1Field.multiply(t, d0, t) {
            ;
                return true
        }
    }
    return false
    }

}