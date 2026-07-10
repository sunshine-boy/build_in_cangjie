// BLS12_381G1MapToCurve.cj — 自动翻译
// 源: org.bouncycastle.crypto.hash2curve.impl.BLS12_381G1MapToCurve
// 模块: bouncycastle::crypto::hash2curve::impl

use bouncycastle::crypto::bls::BLS12_381G1
use bouncycastle::crypto::hash2curve::MapToCurve
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use std::math

class BLS12_381G1MapToCurve {

    public func process(u: BigInt): ECPoint {
    let pointOnEPrime: ECPoint = sswuOnEPrime.process(u)
    let normalised: ECPoint = pointOnEPrime.normalize()
    let xPrime: BigInt = normalised.getAffineXCoord().toBigInteger()
    let yPrime: BigInt = normalised.getAffineYCoord().toBigInteger()
    let xNum: BigInt = horner(K1, K1.size - 1, xPrime)
    let xDen: BigInt = horner(K2, K2.size - 1, xPrime).add(power(xPrime, K2.size)).mod(p)
    let yNum: BigInt = horner(K3, K3.size - 1, xPrime)
    let yDen: BigInt = horner(K4, K4.size - 1, xPrime).add(power(xPrime, K4.size)).mod(p)
    let x: BigInt = xNum * xDen.modInverse(p).mod(p)
    let y: BigInt = yPrime * yNum.mod(p)            .multiply(yDen.modInverse(p)).mod(p)
    return curveE.createPoint(x, y)
    }

    public func horner(coeffs: Array<BigInt>, topIndex: Int64, x: BigInt): BigInt {
    let acc: BigInt = coeffs[topIndex]
    var i = topIndex - 1
    while (i >= 0) {
        acc = acc * x.add(coeffs[i]).mod(p)
        --i
    }
    return acc
    }

    public func power(base: BigInt, exponent: Int64): BigInt {
    return base.modPow(exponent, p)
    }

}