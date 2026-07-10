// ScaleXPointMap.cj — 自动翻译
// 源: org.bouncycastle.math.ec.ScaleXPointMap
// 模块: bouncycastle::math::ec

class ScaleXPointMap {

    public func map(p: ECPoint): ECPoint {
    return p.scaleX(scale)
    }

}