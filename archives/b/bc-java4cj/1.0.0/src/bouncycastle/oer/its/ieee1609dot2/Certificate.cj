// Certificate.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.Certificate
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ieee1609dot2::basetypes::Signature
use bouncycastle::oer::its::ieee1609dot2::basetypes::UINT8

class Certificate {

    static public func getInstance(value: Any): Certificate {
    if (value instanceof Certificate)        {
            return (Certificate) {
        value
    }
    if (value != null)        {
            return new Certificate(ASN1Sequence.getInstance(value)) {
    }
    return null
    }

}