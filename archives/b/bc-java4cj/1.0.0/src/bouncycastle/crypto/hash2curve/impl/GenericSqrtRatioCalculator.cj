// GenericSqrtRatioCalculator.cj — 自动翻译
// 源: org.bouncycastle.crypto.hash2curve.impl.GenericSqrtRatioCalculator
// 模块: bouncycastle::crypto::hash2curve::impl

use bouncycastle::crypto::hash2curve::H2cUtils
use bouncycastle::crypto::hash2curve::SqrtRatioCalculator
use bouncycastle::math::ec::ECCurve
use std::math

class GenericSqrtRatioCalculator {

    public func calculateC1(): Int64 {
    let qMinusOne: BigInt = this.q - BigInteger.ONE
    let c1: Int64 = 0
    while (qMinusOne.mod(2).equals(BigInteger.ZERO))        {
            qMinusOne = qMinusOne.divide(2) {
        c1++
    }
    return c1
    }

    public func sqrtRatio(u: final BigInteger, v: final BigInteger): SqrtRatio {
    let tv1: BigInt = this.c6
    let tv2: BigInt = v.modPow(this.c4, this.q)
    let tv3: BigInt = tv2.modPow(2, this.q)
    tv3 = tv3 * v.mod(this.q)
    let tv5: BigInt = u * tv3.mod(this.q)
    tv5 = tv5.modPow(this.c3, this.q)
    tv5 = tv5 * tv2.mod(this.q)
    tv2 = tv5 * v.mod(this.q)
    tv3 = tv5 * u.mod(this.q)
    let tv4: BigInt = tv3 * tv2.mod(this.q)
    tv5 = tv4.modPow(this.c5, this.q)
    final boolean isQR = tv5 == BigInteger.ONE
    tv2 = tv3 * this.c7.mod(this.q)
    tv5 = tv4 * tv1.mod(this.q)
    tv3 = H2cUtils.cmov(tv2, tv3, isQR)
    tv4 = H2cUtils.cmov(tv5, tv4, isQR)
    var i = this.c1
    while (i >= 2) {
        tv5 = i - 2
        tv5 = 2.pow(tv5.intValue())
        tv5 = tv4.modPow(tv5, this.q)
        final boolean e1 = tv5 == BigInteger.ONE
        tv2 = tv3 * tv1.mod(this.q)
        tv1 = tv1 * tv1.mod(this.q)
        tv5 = tv4 * tv1.mod(this.q)
        tv3 = H2cUtils.cmov(tv2, tv3, e1)
        tv4 = H2cUtils.cmov(tv5, tv4, e1)
        i--
    }
    return SqrtRatio(isQR, tv3)
    }

}