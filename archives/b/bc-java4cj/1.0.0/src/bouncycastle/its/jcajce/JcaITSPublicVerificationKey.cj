// JcaITSPublicVerificationKey.cj — 自动翻译
// 源: org.bouncycastle.its.jcajce.JcaITSPublicVerificationKey
// 模块: bouncycastle::its::jcajce

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTNamedCurves
use bouncycastle::asn1::sec::SECObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTNamedCurves
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::its::ITSPublicVerificationKey
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::oer::its::ieee1609dot2::basetypes::EccCurvePoint
use bouncycastle::oer::its::ieee1609dot2::basetypes::EccP256CurvePoint
use bouncycastle::oer::its::ieee1609dot2::basetypes::EccP384CurvePoint
use bouncycastle::oer::its::ieee1609dot2::basetypes::Point256
use bouncycastle::oer::its::ieee1609dot2::basetypes::Point384
use bouncycastle::oer::its::ieee1609dot2::basetypes::PublicVerificationKey
use std::security

interface JcaITSPublicVerificationKey {

    public func setProvider(provider: Provider): Builder {
    this.helper = new ProviderJcaJceHelper(provider)
    return this
    }

    public func build(verificationKey: PublicVerificationKey): JcaITSPublicVerificationKey {
    return JcaITSPublicVerificationKey(verificationKey, helper)
    }

    public func getKey(): PublicKey {
    var params: X9ECParameters
    match (verificationKey.getChoice())        {
        case PublicVerificationKey.ecdsaNistP256:
            params = NISTNamedCurves.getByOID(SECObjectIdentifiers.secp256r1);
            break;
        case PublicVerificationKey.ecdsaBrainpoolP256r1:
            params = TeleTrusTNamedCurves.getByOID(TeleTrusTObjectIdentifiers.brainpoolP256r1);
            break;
        case PublicVerificationKey.ecdsaBrainpoolP384r1:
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
    try        {
            KeyFactory keyFactory = helper.createKeyFactory("EC");
            ECParameterSpec spec = ECUtil.convertToSpec(params);
            java.security.spec.ECPoint jPoint = ECUtil.convertPoint(point);
            return keyFactory.generatePublic(new ECPublicKeySpec(jPoint, spec));
        }
    catch (Exception e)        {
            throw new IllegalStateException(e.getMessage(), e);
        }
    }

}