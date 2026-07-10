// ScaleYPointMap.cj — 自动翻译
// 源: org.bouncycastle.math.ec.ScaleYPointMap
// 模块: bouncycastle::math::ec

class ScaleYPointMap {

    public func map(p: ECPoint): ECPoint {
    return p.scaleY(scale)
    }

}