// LinkageValue.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.LinkageValue
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DEROctetString
use std::io

class LinkageValue {

    static public func getInstance(src: Any): LinkageValue {
    if (src instanceof LinkageValue)        {
            return (LinkageValue) {
        src
    }
    else if (src != null)        {
            return new LinkageValue(ASN1OctetString.getInstance(src).getOctets());
        }
    return null
    }

}