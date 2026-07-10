// ToBeSignedLinkCertificateRca.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.ToBeSignedLinkCertificateRca
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ieee1609dot2::HashedData
use bouncycastle::oer::its::ieee1609dot2::basetypes::Time32

class ToBeSignedLinkCertificateRca {

    static public func getInstance(o: Any): ToBeSignedLinkCertificateRca {
    if (o instanceof ToBeSignedLinkCertificateRca)        {
            return (ToBeSignedLinkCertificateRca) {
        o
    }
    if (o instanceof ToBeSignedLinkCertificate)        {
            return new ToBeSignedLinkCertificateRca((ToBeSignedLinkCertificate)o) {
    }
    if (o != null)        {
            return new ToBeSignedLinkCertificateRca(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}