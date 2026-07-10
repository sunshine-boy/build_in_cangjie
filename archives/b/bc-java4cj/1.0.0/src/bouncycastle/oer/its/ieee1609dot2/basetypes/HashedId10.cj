// HashedId10.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.HashedId10
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1OctetString

class HashedId10 {

    static public func getInstance(src: Any): HashedId10 {
    if (src instanceof HashedId10)        {
            return (HashedId10) {
        src
    }
    if (src != null)        {
            byte[] octetString = ASN1OctetString.getInstance(src).getOctets();
            return new HashedId10(octetString) {
    }
    return null
    }

}