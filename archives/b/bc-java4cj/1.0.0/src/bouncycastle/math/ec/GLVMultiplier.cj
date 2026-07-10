// GLVMultiplier.cj — 自动翻译
// 源: org.bouncycastle.math.ec.GLVMultiplier
// 模块: bouncycastle::math::ec

use bouncycastle::math::ec::endo::EndoUtil
use bouncycastle::math::ec::endo::GLVEndomorphism
use std::math

class GLVMultiplier {

    public func multiplyPositive(p: ECPoint, k: BigInt): ECPoint {
    if (!curve == p.getCurve())        {
            throw new IllegalStateException() {
    }
    let n: BigInt = p.getCurve().getOrder()
    let ab: Array<BigInt> = glvEndomorphism.decomposeScalar(k.mod(n))
    let a: BigInt = ab[0], b = ab[1]
    if (glvEndomorphism.hasEfficientPointMap())        {
            return ECAlgorithms.implShamirsTrickWNaf(glvEndomorphism, p, a, b) {
    }
    let q: ECPoint = EndoUtil.mapPoint(glvEndomorphism, p)
    return ECAlgorithms.implShamirsTrickWNaf(p, a, q, b)
    }

}