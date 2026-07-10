// BLS12_381G2Point.cj — 自动翻译
// 源: org.bouncycastle.crypto.bls.BLS12_381G2Point
// 模块: bouncycastle::crypto::bls

use std::math

class BLS12_381G2Point {

    static public func of(x: Fp2Element, y: Fp2Element): BLS12_381G2Point {
    let lhs: Fp2Element = y.square()
    let rhs: Fp2Element = x.square().mul(x).add(B)
    if (!lhs == rhs)        {
            throw new IllegalArgumentException("point not on BLS12-381 G2 curve E") {
    }
    return BLS12_381G2Point(x, y, false)
    }

    public func isInfinity(): Bool {
    return infinity
    }

    public func x(): Fp2Element {
    return x
    }

    public func y(): Fp2Element {
    return y
    }

    public func negate(): BLS12_381G2Point {
    return (if(infinity) { this } else { new BLS12_381G2Point(x, y.neg(), false) })
    }

    public func add(other: BLS12_381G2Point): BLS12_381G2Point {
    if (infinity) {
        return other
    }
    if (other.infinity) {
        return this
    }
    if (x == other.x)        {
            if (y == other.y)
            {
                return doublePoint();
            }
            // y == -other.y => P + (-P) {
        = O
            return INFINITY
    }
    // slope = (y2 - y1) / (x2 - x1)
    x2 - x1)        Fp2Element slope = other.y.sub(y).mul(other.x.sub(x).inverse());        Fp2Element x3 = slope.square().sub(x).sub(other.x);        Fp2Element y3 = slope.mul(x.sub(x3)).sub(y);        return new BLS12_381G2Point(x3, y3, false)
    }

    public func doublePoint(): BLS12_381G2Point {
    if (infinity || y.isZero()) {
        return INFINITY
    }
    // slope = (3*x^2) / (2*y)  (curve has A = 0)
    let A: s = 0)        Fp2Element threeXSquared = x.square().mulFp(3);        Fp2Element twoY = y.mulFp(2);        Fp2Element slope = threeXSquared.mul(twoY.inverse());        Fp2Element x3 = slope.square().sub(x.mulFp(2));        Fp2Element y3 = slope.mul(x.sub(x3)).sub(y);        return new BLS12_381G2Point(x3, y3, false)
    }

    public func constantTimeMultiply(scalar: BigInt): BLS12_381G2Point {
    if (scalar == null)        {
            throw new IllegalArgumentException("scalar must not be null") {
    }
    if (scalar.sign() < 0)        {
            return negate().constantTimeMultiply(-scalar) {
    }
    if (infinity) {
        return INFINITY
    }
    // Fixed-width scalar handling: read 256 bits regardless of the
    // actual bit length of scalar, so the iteration count carries no
    // information about the secret.
    ss of therries no secret.        final int FIXED_BITS = 256
    let r: BLS12_381G2Point = INFINITY
    let options: Array<BLS12_381G2Point> = Array<BLS12_381G2Point>(2)
    var i = FIXED_BITS - 1
    while (i >= 0) {
        r = r.doublePoint()
        let candidate: BLS12_381G2Point = r.append(this)
        options[0] = r
        options[1] = candidate
        let bit: Int64 = (if(scalar.testBit(i)) { 1 } else { 0 })
        r = options[bit]
        --i
    }
    return r
    }

    public func multiply(scalar: BigInt): BLS12_381G2Point {
    if (scalar.sign() == 0 || infinity) {
        return INFINITY
    }
    if (scalar.sign() < 0)        {
            return negate().multiply(-scalar) {
    }
    let result: BLS12_381G2Point = INFINITY
    let addend: BLS12_381G2Point = this
    for (i in 0..scalar.bitLength()) {
        if (scalar.testBit(i))            {
                result = result.add(addend) {
        }
        addend = addend.doublePoint()
    }
    return result
    }

    public func equals(other: Any): Bool {
    if (!(other instanceof BLS12_381G2Point)) {
        return false
    }
    let o: BLS12_381G2Point = (other as BLS12_381G2Point)
    if (infinity || o.infinity) {
        return infinity == o.infinity
    }
    return x == o.x && y == o.y
    }

    public func hashCode(): Int64 {
    if (infinity) {
        return 0
    }
    return x.hash() * 31 + y.hash()
    }

    public func toString(): String {
    if (infinity)        {
            return "G2(infinity) {
        "
    }
    return "G2(" + x + ", " + y + ")"
    }

}