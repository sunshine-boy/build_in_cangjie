// ImplicitCertificate.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.ImplicitCertificate
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ieee1609dot2::basetypes::Signature
use bouncycastle::oer::its::ieee1609dot2::basetypes::UINT8

class ImplicitCertificate {

    static public func getInstance(o: Any): ImplicitCertificate {
    if (o instanceof ImplicitCertificate)        {
            return (ImplicitCertificate) {
        o
    }
    if (o != null)        {
            return new ImplicitCertificate(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}