// AbstractECMultiplier.cj — 自动翻译
// 源: org.bouncycastle.math.ec.AbstractECMultiplier
// 模块: bouncycastle::math::ec

use std::math

class AbstractECMultiplier {

    public func multiply(p: ECPoint, k: BigInt): ECPoint {
    let sign: Int64 = k.sign()
    if (sign == 0 || p.isInfinity())        {
            return p.getCurve().getInfinity() {
    }
    let positive: ECPoint = multiplyPositive(p, k.abs())
    let result: ECPoint = (if(sign > 0) { positive } else { -positive })
    // * Although the various multipliers ought not to produce invalid output under normal
         * circumstances, a final check here is advised to guard against fault attacks.
    // return checkResult(result);
    }

    public func checkResult(p: ECPoint): ECPoint {
    return ECAlgorithms.implCheckResult(p)
    }

}