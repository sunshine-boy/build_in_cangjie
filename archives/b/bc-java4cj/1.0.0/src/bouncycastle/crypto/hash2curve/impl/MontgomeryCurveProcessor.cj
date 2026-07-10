// MontgomeryCurveProcessor.cj — 自动翻译
// 源: org.bouncycastle.crypto.hash2curve.impl.MontgomeryCurveProcessor
// 模块: bouncycastle::crypto::hash2curve::impl

use bouncycastle::crypto::hash2curve::CurveProcessor
use bouncycastle::crypto::hash2curve::data::AffineXY
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use std::math

class MontgomeryCurveProcessor {

    public func add(P: final ECPoint, Q: final ECPoint): ECPoint {
    // Convert Montgomery-coded inputs to real Weierstrass ECPoints
    ECPoints        final ECPoint Pw = Fmtow(P).toPoint(curve)
    final ECPoint Qw = Fmtow(Q).toPoint(curve)
    // Do group law using BC's Weierstrass implementation
    mentation        final ECPoint Rw = Pw.append(Qw).normalize()
    // Convert back to Montgomery coordinates, then pack into an ECPoint carrier
    t carrier        return Fwtom(Rw).toPoint(curve)
    }

    public func clearCofactor(P: final ECPoint): ECPoint {
    if (P.isInfinity()) {
        return P
    }
    final ECPoint Pw = Fmtow(P).toPoint(curve)
    return Pw * hEff.normalize()
    }

    public func mapToAffineXY(p: final ECPoint): AffineXY {
    return Fwtom(p.normalize())
    }

    public func Fmtow(xM: final BigInteger, yM: final BigInteger): AffineXY {
    final BigInteger inv3 = 3.modInverse(p)
    // A = J/K
    / A = J/K        final BigInteger A = J.mod(p).multiply(K.mod(p).modInverse(p)).mod(p)
    // xW = xM + A/3
    xM + A/3        final BigInteger xW = xM.mod(p).add(A * inv3.mod(p)).mod(p)
    // yW = yM / K
    = yM / K        final BigInteger invK = K.mod(p).modInverse(p)
    final BigInteger yW = yM.mod(p).multiply(invK).mod(p)
    return AffineXY(xW, yW)
    }

    public func Fwtom(xW: final BigInteger, yW: final BigInteger): AffineXY {
    final BigInteger inv3 = 3.modInverse(p)
    // A = J/K
    / A = J/K        final BigInteger A = J.mod(p).multiply(K.mod(p).modInverse(p)).mod(p)
    // xM = xW - A/3
    xW - A/3        final BigInteger xM = xW.mod(p).subtract(A * inv3.mod(p)).mod(p)
    // yM = yW * K
    = yW * K        final BigInteger yM = yW.mod(p).multiply(K.mod(p)).mod(p)
    return AffineXY(xM, yM)
    }

}