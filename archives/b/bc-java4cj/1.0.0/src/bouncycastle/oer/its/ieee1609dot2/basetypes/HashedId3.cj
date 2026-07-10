// HashedId3.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.HashedId3
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1OctetString

class HashedId3 {

    static public func getInstance(src: Any): HashedId3 {
    if (src instanceof HashedId3)        {
            return (HashedId3) {
        src
    }
    if (src != null)        {
            byte[] octetString = ASN1OctetString.getInstance(src).getOctets();
            return new HashedId3(octetString) {
    }
    return null
    }

}