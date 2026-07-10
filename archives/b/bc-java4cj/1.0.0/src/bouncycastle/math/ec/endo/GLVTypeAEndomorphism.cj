// GLVTypeAEndomorphism.cj — 自动翻译
// 源: org.bouncycastle.math.ec.endo.GLVTypeAEndomorphism
// 模块: bouncycastle::math::ec::endo

use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPointMap
use bouncycastle::math::ec::ScaleYNegateXPointMap
use std::math

class GLVTypeAEndomorphism {

    public func decomposeScalar(k: BigInt): Array<BigInt> {
    return EndoUtil.decomposeScalar(parameters.getSplitParams(), k)
    }

    public func getPointMap(): ECPointMap {
    return pointMap
    }

    public func hasEfficientPointMap(): Bool {
    return true
    }

}