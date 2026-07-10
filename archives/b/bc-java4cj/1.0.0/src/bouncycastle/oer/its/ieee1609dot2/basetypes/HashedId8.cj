// HashedId8.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.HashedId8
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1OctetString

class HashedId8 {

    static public func getInstance(src: Any): HashedId8 {
    if (src instanceof HashedId8)        {
            return (HashedId8) {
        src
    }
    if (src != null)        {
            byte[] octetString = ASN1OctetString.getInstance(src).getOctets();
            return new HashedId8(octetString) {
    }
    return null
    }

}