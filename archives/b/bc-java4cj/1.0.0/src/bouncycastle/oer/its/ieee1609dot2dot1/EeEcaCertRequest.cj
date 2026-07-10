// EeEcaCertRequest.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2dot1.EeEcaCertRequest
// 模块: bouncycastle::oer::its::ieee1609dot2dot1

use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERIA5String
use bouncycastle::oer::OEROptional
use bouncycastle::oer::its::ItsUtils
use bouncycastle::oer::its::ieee1609dot2::CertificateType
use bouncycastle::oer::its::ieee1609dot2::ToBeSignedCertificate
use bouncycastle::oer::its::ieee1609dot2::basetypes::Time32
use bouncycastle::oer::its::ieee1609dot2::basetypes::UINT8

class EeEcaCertRequest {

    static public func getInstance(o: Any): EeEcaCertRequest {
    if (o instanceof EeEcaCertRequest)        {
            return (EeEcaCertRequest) {
        o
    }
    if (o != null)        {
            return new EeEcaCertRequest(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(            version,            generationTime,            type,            tbsCert,            OEROptional.getInstance(canonicalId))
    }

    public func getVersion(): UINT8 {
    return version
    }

    public func getGenerationTime(): Time32 {
    return generationTime
    }

    public func getType(): CertificateType {
    return type
    }

    public func getTbsCert(): ToBeSignedCertificate {
    return tbsCert
    }

    public func getCanonicalId(): ASN1IA5String {
    return canonicalId
    }

    public func createEeEcaCertRequest(): EeEcaCertRequest {
    return EeEcaCertRequest(version, generationTime, type, tbsCert, canonicalId)
    }

}