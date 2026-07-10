// ScaleYNegateXPointMap.cj — 自动翻译
// 源: org.bouncycastle.math.ec.ScaleYNegateXPointMap
// 模块: bouncycastle::math::ec

class ScaleYNegateXPointMap {

    public func map(p: ECPoint): ECPoint {
    return p.scaleYNegateX(scale)
    }

}