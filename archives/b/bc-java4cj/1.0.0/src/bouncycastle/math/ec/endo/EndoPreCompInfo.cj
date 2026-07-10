// EndoPreCompInfo.cj — 自动翻译
// 源: org.bouncycastle.math.ec.endo.EndoPreCompInfo
// 模块: bouncycastle::math::ec::endo

use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::PreCompInfo

class EndoPreCompInfo {

    public func getEndomorphism(): ECEndomorphism {
    return endomorphism
    }

    public func setEndomorphism(endomorphism: ECEndomorphism) {
    this.endomorphism = endomorphism
    }

    public func getMappedPoint(): ECPoint {
    return mappedPoint
    }

    public func setMappedPoint(mappedPoint: ECPoint) {
    this.mappedPoint = mappedPoint
    }

}