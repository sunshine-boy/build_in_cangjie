// CertificateSubjectAttributes.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.basetypes.CertificateSubjectAttributes
// 模块: bouncycastle::oer::its::etsi102941::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::OEROptional
use bouncycastle::oer::its::ieee1609dot2::CertificateId
use bouncycastle::oer::its::ieee1609dot2::SequenceOfPsidGroupPermissions
use bouncycastle::oer::its::ieee1609dot2::basetypes::GeographicRegion
use bouncycastle::oer::its::ieee1609dot2::basetypes::SequenceOfPsidSsp
use bouncycastle::oer::its::ieee1609dot2::basetypes::SubjectAssurance
use bouncycastle::oer::its::ieee1609dot2::basetypes::ValidityPeriod

class CertificateSubjectAttributes {

    static public func getInstance(o: Any): CertificateSubjectAttributes {
    if (o instanceof CertificateSubjectAttributes)        {
            return (CertificateSubjectAttributes) {
        o
    }
    if (o != null)        {
            return new CertificateSubjectAttributes(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getId(): CertificateId {
    return id
    }

    public func getValidityPeriod(): ValidityPeriod {
    return validityPeriod
    }

    public func getRegion(): GeographicRegion {
    return region
    }

    public func getAssuranceLevel(): SubjectAssurance {
    return assuranceLevel
    }

    public func getAppPermissions(): SequenceOfPsidSsp {
    return appPermissions
    }

    public func getCertIssuePermissions(): SequenceOfPsidGroupPermissions {
    return certIssuePermissions
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new ASN1Encodable[]{
            OEROptional.getInstance(id),
            OEROptional.getInstance(validityPeriod),
            OEROptional.getInstance(region),
            OEROptional.getInstance(assuranceLevel),
            OEROptional.getInstance(appPermissions),
            OEROptional.getInstance(certIssuePermissions)
        }
    )
    }

}