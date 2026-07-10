// ScaleXNegateYPointMap.cj — 自动翻译
// 源: org.bouncycastle.math.ec.ScaleXNegateYPointMap
// 模块: bouncycastle::math::ec

class ScaleXNegateYPointMap {

    public func map(p: ECPoint): ECPoint {
    return p.scaleXNegateY(scale)
    }

}