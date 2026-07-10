// EtsiTs103097Certificate.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi103097.EtsiTs103097Certificate
// 模块: bouncycastle::oer::its::etsi103097

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ieee1609dot2::CertificateBase
use bouncycastle::oer::its::ieee1609dot2::CertificateType
use bouncycastle::oer::its::ieee1609dot2::ExplicitCertificate
use bouncycastle::oer::its::ieee1609dot2::IssuerIdentifier
use bouncycastle::oer::its::ieee1609dot2::ToBeSignedCertificate
use bouncycastle::oer::its::ieee1609dot2::basetypes::Signature
use bouncycastle::oer::its::ieee1609dot2::basetypes::UINT8

class EtsiTs103097Certificate {

    static public func getInstance(src: Any): EtsiTs103097Certificate {
    if (src instanceof EtsiTs103097Certificate)        {
            return (EtsiTs103097Certificate) {
        src
    }
    if (src != null)        {
            return new EtsiTs103097Certificate(ASN1Sequence.getInstance(src)) {
    }
    return null
    }

}