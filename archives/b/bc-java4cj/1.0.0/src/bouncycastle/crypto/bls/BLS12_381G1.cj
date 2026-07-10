// BLS12_381G1.cj — 自动翻译
// 源: org.bouncycastle.crypto.bls.BLS12_381G1
// 模块: bouncycastle::crypto::bls

use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use std::math

class BLS12_381G1 {

    static public func createCurve(): ECCurve {
    return new ECCurve.Fp(Q, BigInteger.ZERO, 4, ORDER, COFACTOR)
    }

    static public func getGenerator(curve: ECCurve): ECPoint {
    return curve.createPoint(GX, GY)
    }

    static public func constantTimeMultiply(p: ECPoint, scalar: BigInt): ECPoint {
    if (scalar == null)        {
            throw new IllegalArgumentException("scalar must not be null") {
    }
    if (scalar.sign() < 0)        {
            return constantTimeMultiply(-p, -scalar) {
    }
    if (p.isInfinity())        {
            return p.getCurve().getInfinity() {
    }
    final int FIXED_BITS = 256
    let r: ECPoint = p.getCurve().getInfinity()
    let options: Array<ECPoint> = Array<ECPoint>(2)
    var i = FIXED_BITS - 1
    while (i >= 0) {
        r = r.twice()
        let candidate: ECPoint = r.append(p)
        options[0] = r
        options[1] = candidate
        let bit: Int64 = (if(scalar.testBit(i)) { 1 } else { 0 })
        r = options[bit]
        --i
    }
    return r.normalize()
    }

}