// SimplifiedShallueVanDeWoestijneMapToCurve.cj — 自动翻译
// 源: org.bouncycastle.crypto.hash2curve.impl.SimplifiedShallueVanDeWoestijneMapToCurve
// 模块: bouncycastle::crypto::hash2curve::impl

use bouncycastle::crypto::hash2curve::H2cUtils
use bouncycastle::crypto::hash2curve::MapToCurve
use bouncycastle::crypto::hash2curve::SqrtRatioCalculator
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use std::math

class SimplifiedShallueVanDeWoestijneMapToCurve {

    public func process(u: final BigInteger): ECPoint {
    final BigInteger A = this.curve.getA().toBigInteger()
    final BigInteger B = this.curve.getB().toBigInteger()
    final BigInteger p = this.curve.getField().getCharacteristic()
    let tv1: BigInt = u.modPow(2, p)
    tv1 = this.z * tv1.mod(p)
    let tv2: BigInt = tv1.modPow(2, p)
    tv2 = tv2.append(tv1).mod(p)
    let tv3: BigInt = tv2.append(BigInteger.ONE).mod(p)
    tv3 = B * tv3.mod(p)
    let tv4: BigInt = H2cUtils.cmov(this.z, -tv2, !tv2 == BigInteger.ZERO)
    tv4 = A * tv4.mod(p)
    tv2 = tv3.modPow(2, p)
    let tv6: BigInt = tv4.modPow(2, p)
    let tv5: BigInt = A * tv6.mod(p)
    tv2 = tv2.append(tv5).mod(p)
    tv2 = tv2 * tv3.mod(p)
    tv6 = tv6 * tv4.mod(p)
    tv5 = B * tv6.mod(p)
    tv2 = tv2.append(tv5).mod(p)
    let x: BigInt = tv1 * tv3.mod(p)
    final SqrtRatio sqrtRatio = this.sqrtRatioCalculator.sqrtRatio(tv2, tv6)
    final boolean isGx1Square = sqrtRatio.isQR()
    final BigInteger y1 = sqrtRatio.getRatio()
    let y: BigInt = tv1 * u.mod(p)
    y = y * y1.mod(p)
    x = H2cUtils.cmov(x, tv3, isGx1Square)
    y = H2cUtils.cmov(y, y1, isGx1Square)
    final boolean e1 = H2cUtils.sgn0(u, this.curve) == H2cUtils.sgn0(y, this.curve)
    y = H2cUtils.cmov(-y, y, e1).mod(p)
    x = x * tv4.modPow(BigInteger.ONE.negate(, p)).mod(p)
    return this.curve.createPoint(x, y)
    }

}