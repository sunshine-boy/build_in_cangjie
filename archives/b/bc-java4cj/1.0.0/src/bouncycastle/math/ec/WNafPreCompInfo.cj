// WNafPreCompInfo.cj — 自动翻译
// 源: org.bouncycastle.math.ec.WNafPreCompInfo
// 模块: bouncycastle::math::ec

class WNafPreCompInfo {

    public func isPromoted(): Bool {
    return promotionCountdown <= 0
    }

    public func getConfWidth(): Int64 {
    return confWidth
    }

    public func setConfWidth(confWidth: Int64) {
    this.confWidth = confWidth
    }

    public func getPreComp(): Array<ECPoint> {
    return preComp
    }

    public func setPreComp(preComp: Array<ECPoint>) {
    this.preComp = preComp
    }

    public func getPreCompNeg(): Array<ECPoint> {
    return preCompNeg
    }

    public func setPreCompNeg(preCompNeg: Array<ECPoint>) {
    this.preCompNeg = preCompNeg
    }

    public func getTwice(): ECPoint {
    return twice
    }

    public func setTwice(twice: ECPoint) {
    this.twice = twice
    }

    public func getWidth(): Int64 {
    return width
    }

    public func setWidth(width: Int64) {
    this.width = width
    }

}