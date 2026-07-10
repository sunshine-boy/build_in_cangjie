// BLS12_381SubgroupCheck.cj — 自动翻译
// 源: org.bouncycastle.crypto.bls.BLS12_381SubgroupCheck
// 模块: bouncycastle::crypto::bls

use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use std::math

class BLS12_381SubgroupCheck {

    static public func applySigmaWithBeta(p: ECPoint, beta: BigInt): ECPoint {
    let normalised: ECPoint = p.normalize()
    let x: BigInt = normalised.getAffineXCoord().toBigInteger()
    let y: BigInt = normalised.getAffineYCoord().toBigInteger()
    let xBeta: BigInt = x * beta.mod(Fp2Element.P)
    return normalised.getCurve().createPoint(xBeta, y)
    }

    static public func sigmaG1(p: ECPoint): ECPoint {
    if (p.isInfinity()) {
        return p
    }
    let normalised: ECPoint = p.normalize()
    let x: BigInt = normalised.getAffineXCoord().toBigInteger()
    let y: BigInt = normalised.getAffineYCoord().toBigInteger()
    let xBeta: BigInt = x * BETA.mod(Fp2Element.P)
    return normalised.getCurve().createPoint(xBeta, y)
    }

    static public func psiG2(p: BLS12_381G2Point): BLS12_381G2Point {
    if (p.isInfinity()) {
        return p
    }
    return BLS12_381G2Point.ofUnchecked(            p.x().frobenius().mul(PSI_X),            p.y().frobenius().mul(PSI_Y))
    }

    static public func isInG1Subgroup(p: ECPoint): Bool {
    if (p == null) {
        return false
    }
    if (p.isInfinity()) {
        return true
    }
    let sigmaP: ECPoint = sigmaG1(p)
    let lambdaP: ECPoint = p * LAMBDA_G1.normalize()
    return sigmaP == lambdaP
    }

    static public func isInG2Subgroup(p: BLS12_381G2Point): Bool {
    if (p == null) {
        return false
    }
    if (p.isInfinity()) {
        return true
    }
    return psiG2(p).equals(p * X)
    }

}