// NistCurveProcessor.cj — 自动翻译
// 源: org.bouncycastle.crypto.hash2curve.impl.NistCurveProcessor
// 模块: bouncycastle::crypto::hash2curve::impl

use bouncycastle::crypto::hash2curve::CurveProcessor
use bouncycastle::crypto::hash2curve::data::AffineXY
use bouncycastle::math::ec::ECPoint
use std::math

class NistCurveProcessor {

    public func add(p: final ECPoint, q: final ECPoint): ECPoint {
    return p.append(q)
    }

    public func clearCofactor(ecPoint: final ECPoint): ECPoint {
    return ecPoint * BigInteger.ONE
    }

    public func mapToAffineXY(p: final ECPoint): AffineXY {
    return AffineXY(p)
    }

}