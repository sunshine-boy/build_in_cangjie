// AffineXY.cj — 自动翻译
// 源: org.bouncycastle.crypto.hash2curve.data.AffineXY
// 模块: bouncycastle::crypto::hash2curve::data

use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use std::math

class AffineXY {

    public func toPoint(curve: ECCurve): ECPoint {
    return curve.createPoint(getX(), getY()).normalize()
    }

    public func getX(): BigInt {
    return x
    }

    public func getY(): BigInt {
    return y
    }

}