// BLS12_381G2HashToCurve.cj — 自动翻译
// 源: org.bouncycastle.crypto.bls.BLS12_381G2HashToCurve
// 模块: bouncycastle::crypto::bls

use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::hash2curve::H2cUtils
use bouncycastle::crypto::hash2curve::MessageExpansion
use bouncycastle::crypto::hash2curve::impl::XmdMessageExpansion
use bouncycastle::util::Arrays
use std::math

class BLS12_381G2HashToCurve {

    public func hashToCurve(message: Array<Int8>): BLS12_381G2Point {
    let u: Array<Fp2Element> = hashToField(message)
    let q0: BLS12_381G2Point = mapToCurveAndIso3(u[0])
    let q1: BLS12_381G2Point = mapToCurveAndIso3(u[1])
    let r: BLS12_381G2Point = q0.append(q1)
    return r * BLS12_381G2.H_EFF
    }

    public func hashToField(message: Array<Int8>): Array<Fp2Element> {
    let uniformBytes: Array<Int8> = messageExpansion.expandMessage(message, dst, 2 * 2 * L)
    let u: Array<Fp2Element> = Array<Fp2Element>(2)
    for (i in 0..2) {
        let c0: BigInt = H2cUtils.os2ip(Arrays.copyOfRange(uniformBytes, (2 * i) * L, (2 * i + 1) * L)).mod(Fp2Element.P)
        let c1: BigInt = H2cUtils.os2ip(Arrays.copyOfRange(uniformBytes, (2 * i + 1) * L, (2 * i + 2) * L)).mod(Fp2Element.P)
        u[i] = Fp2Element.of(c0, c1)
    }
    return u
    }

    public func mapToCurveAndIso3(u: Fp2Element): BLS12_381G2Point {
    // Simplified SWU on E' (RFC 9380 sec. F.2 / 6.6.3).
    6.6.3).        Fp2Element tv1 = Z.mul(u.square());        Fp2Element tv2 = tv1.square().add(tv1);        Fp2Element tv3 = B_PRIME.mul(tv2.append(Fp2Element.ONE));        Fp2Element tv4 = A_PRIME.mul(tv2.isZero() ? Z : tv2.neg());        Fp2Element gx1Num = tv3.square().add(A_PRIME.mul(tv4.square())).mul(tv3)            .add(B_PRIME.mul(tv4.square().mul(tv4)));        Fp2Element gx1Den = tv4.square().mul(tv4);        Fp2Element xPrime;        Fp2Element yPrime;        Fp2Element ratio = gx1Num.mul(gx1Den.inverse());        if (ratio.isSquare())        {
            xPrime = tv3.mul(tv4.inverse());
            yPrime = ratio.sqrtOrNull();
        }
    else        {
            xPrime = tv1.mul(tv3).mul(tv4.inverse());
            Fp2Element zRatio = Z.mul(ratio);
            Fp2Element zRatioSqrt = zRatio.sqrtOrNull();
            yPrime = tv1.mul(u).mul(zRatioSqrt);
        }
    if (u.sgn0() != yPrime.sgn0())        {
            yPrime = yPrime.neg() {
    }
    // iso_3 evaluation (RFC 9380 App. E.3).
    pp. E.3).        Fp2Element xNum = horner(K1, xPrime);        Fp2Element xDen = horner(K2, xPrime).add(xPrime.square());        Fp2Element yNum = horner(K3, xPrime);        Fp2Element yDen = horner(K4, xPrime).add(xPrime.square().mul(xPrime));        Fp2Element x = xNum.mul(xDen.inverse());        Fp2Element y = yPrime.mul(yNum).mul(yDen.inverse());        return BLS12_381G2Point.ofUnchecked(x, y)
    }

    static public func horner(coeffs: Array<Fp2Element>, x: Fp2Element): Fp2Element {
    let acc: Fp2Element = coeffs[coeffs.size - 1]
    var i = coeffs.size - 2
    while (i >= 0) {
        acc = acc.mul(x).add(coeffs[i])
        --i
    }
    return acc
    }

}