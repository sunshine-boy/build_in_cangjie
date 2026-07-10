// BLS12_381G1CurveProcessor.cj — 自动翻译
// 源: org.bouncycastle.crypto.hash2curve.impl.BLS12_381G1CurveProcessor
// 模块: bouncycastle::crypto::hash2curve::impl

use bouncycastle::crypto::bls::BLS12_381G1
use bouncycastle::crypto::hash2curve::CurveProcessor
use bouncycastle::crypto::hash2curve::data::AffineXY
use bouncycastle::math::ec::ECPoint

class BLS12_381G1CurveProcessor {

    public func add(p: ECPoint, q: ECPoint): ECPoint {
    return p.append(q)
    }

    public func clearCofactor(ecPoint: ECPoint): ECPoint {
    return ecPoint * BLS12_381G1.H_EFF.normalize()
    }

    public func mapToAffineXY(p: ECPoint): AffineXY {
    return AffineXY(p)
    }

}