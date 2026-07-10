// ExplicitCertificate.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.ExplicitCertificate
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ieee1609dot2::basetypes::Signature
use bouncycastle::oer::its::ieee1609dot2::basetypes::UINT8

class ExplicitCertificate {

    static public func getInstance(o: Any): ExplicitCertificate {
    if (o instanceof ExplicitCertificate)        {
            return (ExplicitCertificate) {
        o
    }
    if (o != null)        {
            return new ExplicitCertificate(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}