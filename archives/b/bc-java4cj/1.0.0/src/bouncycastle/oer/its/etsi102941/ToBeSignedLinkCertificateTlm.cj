// ToBeSignedLinkCertificateTlm.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.ToBeSignedLinkCertificateTlm
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ieee1609dot2::HashedData
use bouncycastle::oer::its::ieee1609dot2::basetypes::Time32

class ToBeSignedLinkCertificateTlm {

    static public func getInstance(o: Any): ToBeSignedLinkCertificateTlm {
    if (o instanceof ToBeSignedLinkCertificateTlm)        {
            return (ToBeSignedLinkCertificateTlm) {
        o
    }
    if (o instanceof ToBeSignedLinkCertificate)        {
            return new ToBeSignedLinkCertificateTlm((ToBeSignedLinkCertificate)o) {
    }
    if (o != null)        {
            return new ToBeSignedLinkCertificateTlm(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}