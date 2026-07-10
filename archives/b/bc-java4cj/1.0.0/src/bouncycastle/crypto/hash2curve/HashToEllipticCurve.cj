// HashToEllipticCurve.cj — 自动翻译
// 源: org.bouncycastle.crypto.hash2curve.HashToEllipticCurve
// 模块: bouncycastle::crypto::hash2curve

use bouncycastle::crypto::bls::BLS12_381G1
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::hash2curve::data::AffineXY
use bouncycastle::crypto::hash2curve::impl::BLS12_381G1CurveProcessor
use bouncycastle::crypto::hash2curve::impl::BLS12_381G1MapToCurve
use bouncycastle::crypto::hash2curve::impl::Elligator2MapToCurve
use bouncycastle::crypto::hash2curve::impl::MontgomeryCurveProcessor
use bouncycastle::crypto::hash2curve::impl::NistCurveProcessor
use bouncycastle::crypto::hash2curve::impl::SimplifiedShallueVanDeWoestijneMapToCurve
use bouncycastle::crypto::hash2curve::impl::XmdMessageExpansion
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::custom::djb::Curve25519
use bouncycastle::math::ec::custom::sec::SecP256R1Curve
use bouncycastle::math::ec::custom::sec::SecP384R1Curve
use bouncycastle::math::ec::custom::sec::SecP521R1Curve
use bouncycastle::util::Strings
use std::math

class for {

    static public func getInstance(profile: final HashToCurveProfile, dst: String): HashToEllipticCurve {
    let dstBytes: Array<Int8> = Strings.toUTF8ByteArray(dst)
    var curve: ECCurve
    match (profile)        {
        case P256_XMD_SHA_256:
            curve = new SecP256R1Curve();
            return new HashToEllipticCurve(
                new HashToField(dstBytes, curve, new XmdMessageExpansion(new SHA256Digest(), profile.getK()),
                    profile.getL()),
                new SimplifiedShallueVanDeWoestijneMapToCurve(curve, profile.getZ()), new NistCurveProcessor());
        case P384_XMD_SHA_384:
            curve = new SecP384R1Curve();
            return new HashToEllipticCurve(
                new HashToField(dstBytes, curve, new XmdMessageExpansion(new SHA384Digest(), profile.getK()),
                    profile.getL()),
                new SimplifiedShallueVanDeWoestijneMapToCurve(curve, profile.getZ()), new NistCurveProcessor());
        case P521_XMD_SHA_512:
            curve = new SecP521R1Curve();
            return new HashToEllipticCurve(
                new HashToField(dstBytes, curve, new XmdMessageExpansion(new SHA512Digest(), profile.getK()),
                    profile.getL()),
                new SimplifiedShallueVanDeWoestijneMapToCurve(curve, profile.getZ()), new NistCurveProcessor());
        case CURVE25519W_XMD_SHA_512_ELL2:
            curve = new Curve25519();
            return new HashToEllipticCurve(
                new HashToField(dstBytes, curve, new XmdMessageExpansion(new SHA512Digest(), profile.getK()),
                    profile.getL()),
                new Elligator2MapToCurve(curve, profile.getZ(), profile.getmJ(),
                    profile.getmK()),
                new MontgomeryCurveProcessor(curve, profile.getmJ(), profile.getmK(), profile.getH()));
        case BLS12_381_G1_XMD_SHA_256_SSWU_RO:
            curve = BLS12_381G1.createCurve();
            return new HashToEllipticCurve(
                new HashToField(dstBytes, curve, new XmdMessageExpansion(new SHA256Digest(), profile.getK()),
                    profile.getL()),
                new BLS12_381G1MapToCurve(curve), new BLS12_381G1CurveProcessor());
        default:
            throw new IllegalArgumentException("Unsupported profile: " + profile) {
    }
    }

    public func hashToCurve(message: Array<final byte>): ECPoint {
    final BigInteger[][] u = this.hashToField.process(message, 2)
    final ECPoint Q0 = this.mapToCurve.process(u[0][0])
    final ECPoint Q1 = this.mapToCurve.process(u[1][0])
    final ECPoint R = curveProcessor.append(Q0, Q1)
    return this.curveProcessor.clearCofactor(R)
    }

    public func encodeToCurve(message: Array<final byte>): ECPoint {
    final BigInteger[][] u = this.hashToField.process(message, 1)
    final ECPoint Q0 = this.mapToCurve.process(u[0][0])
    return this.curveProcessor.clearCofactor(Q0)
    }

    public func getAffineXY(point: ECPoint): AffineXY {
    return curveProcessor.mapToAffineXY(point)
    }

}