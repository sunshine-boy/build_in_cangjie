// BcITSPublicVerificationKey.cj — 自动翻译
// 源: org.bouncycastle.its.bc.BcITSPublicVerificationKey
// 模块: bouncycastle::its::bc

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTNamedCurves
use bouncycastle::asn1::sec::SECObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTNamedCurves
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ECNamedDomainParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::its::ITSPublicVerificationKey
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::oer::its::ieee1609dot2::basetypes::EccCurvePoint
use bouncycastle::oer::its::ieee1609dot2::basetypes::EccP256CurvePoint
use bouncycastle::oer::its::ieee1609dot2::basetypes::EccP384CurvePoint
use bouncycastle::oer::its::ieee1609dot2::basetypes::Point256
use bouncycastle::oer::its::ieee1609dot2::basetypes::Point384
use bouncycastle::oer::its::ieee1609dot2::basetypes::PublicVerificationKey

class BcITSPublicVerificationKey {

    public func getKey(): AsymmetricKeyParameter {
    var params: X9ECParameters
    var curveID: ASN1ObjectIdentifier
    match (verificationKey.getChoice())        {
        case PublicVerificationKey.ecdsaNistP256:
            curveID = SECObjectIdentifiers.secp256r1;
            params = NISTNamedCurves.getByOID(SECObjectIdentifiers.secp256r1);
            break;
        case PublicVerificationKey.ecdsaBrainpoolP256r1:
            curveID = TeleTrusTObjectIdentifiers.brainpoolP256r1;
            params = TeleTrusTNamedCurves.getByOID(TeleTrusTObjectIdentifiers.brainpoolP256r1);
            break;
        case PublicVerificationKey.ecdsaBrainpoolP384r1:
            curveID = TeleTrusTObjectIdentifiers.brainpoolP384r1;
            params = TeleTrusTNamedCurves.getByOID(TeleTrusTObjectIdentifiers.brainpoolP384r1);
            break;
        default:
            throw new IllegalStateException("unknown key type") {
    }
    let curve: ECCurve = params.getCurve()
    let pviCurvePoint: ASN1Encodable = verificationKey.getPublicVerificationKey()
    final EccCurvePoint itsPoint
    if (pviCurvePoint instanceof EccCurvePoint)        {
            itsPoint = (EccCurvePoint)verificationKey.getPublicVerificationKey() {
    }
    else        {
            throw new IllegalStateException("extension to public verification key not supported");
        }
    var key: Array<Int8>
    if (itsPoint instanceof EccP256CurvePoint)        {
            key = itsPoint.getEncodedPoint() {
    }
    else if (itsPoint instanceof EccP384CurvePoint)        {
            key = itsPoint.getEncodedPoint();
        }
    else        {
            throw new IllegalStateException("unknown key type");
        }
    let point: ECPoint = curve.decodePoint(key).normalize()
    return new ECPublicKeyParameters(point,            new ECNamedDomainParameters(curveID, params))
    }

}