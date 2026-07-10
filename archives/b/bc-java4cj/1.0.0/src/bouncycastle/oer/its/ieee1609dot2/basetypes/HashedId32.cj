// HashedId32.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.HashedId32
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1OctetString

class HashedId32 {

    static public func getInstance(src: Any): HashedId32 {
    if (src instanceof HashedId32)        {
            return (HashedId32) {
        src
    }
    if (src != null)        {
            byte[] octetString = ASN1OctetString.getInstance(src).getOctets();
            return new HashedId32(octetString) {
    }
    return null
    }

}