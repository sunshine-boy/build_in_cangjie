// WTauNafMultiplier.cj — 自动翻译
// 源: org.bouncycastle.math.ec.WTauNafMultiplier
// 模块: bouncycastle::math::ec

use std::math

class WTauNafMultiplier {

    public func multiplyPositive(point: ECPoint, k: BigInt): ECPoint {
    if (!(point instanceof ECPoint.AbstractF2m))        {
            throw new IllegalArgumentException("Only ECPoint.AbstractF2m can be " +
                    "used in WTauNafMultiplier") {
    }
    ECPoint.AbstractF2m p = (ECPoint.AbstractF2m)point
    ECCurve.AbstractF2m curve = (ECCurve.AbstractF2m)p.getCurve()
    let a: Int8 = curve.getA().toBigInteger().byteValue()
    let mu: Int8 = Tnaf.getMu(a)
    let rho: ZTauElement = Tnaf.partModReduction(curve, k, a, mu, (byte)10)
    return multiplyWTnaf(p, rho, a, mu)
    }

    public func precompute(existing: PreCompInfo): PreCompInfo {
    if ((existing is WTauNafPreCompInfo)) {
        return existing
    }
    let result: WTauNafPreCompInfo = WTauNafPreCompInfo()
    result.setPreComp(Tnaf.getPreComp(p, a))
    return result
    }

}