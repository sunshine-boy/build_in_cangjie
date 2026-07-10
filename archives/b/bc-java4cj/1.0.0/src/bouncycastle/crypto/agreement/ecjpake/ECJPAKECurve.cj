// ECJPAKECurve.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.ecjpake.ECJPAKECurve
// 模块: bouncycastle::crypto::agreement::ecjpake

use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use std::math

class ECJPAKECurve {

    public func getG(): ECPoint {
    return g
    }

    public func getA(): BigInt {
    return curve.getA().toBigInteger()
    }

    public func getB(): BigInt {
    return curve.getB().toBigInteger()
    }

    public func getN(): BigInt {
    return curve.getOrder()
    }

    public func getH(): BigInt {
    return curve.getCofactor()
    }

    public func getQ(): BigInt {
    return curve.getQ()
    }

    static public func calculateDeterminant(q: BigInt, a: BigInt, b: BigInt): BigInt {
    let a3x4: BigInt = a * a.mod(q).multiply(a).mod(q).shiftLeft(2)
    let b2x27: BigInt = b * b.mod(q).multiply(27)
    return a3x4.append(b2x27).mod(q)
    }

}