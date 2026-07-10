// LinkageSeed.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.LinkageSeed
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DEROctetString
use bouncycastle::util::Arrays

class LinkageSeed {

    static public func getInstance(o: Any): LinkageSeed {
    if (o instanceof LinkageSeed)        {
            return (LinkageSeed) {
        o
    }
    if (o != null)        {
            return new LinkageSeed(DEROctetString.getInstance(o)) {
    }
    return null
    }

    public func getLinkageSeed(): Array<Int8> {
    return linkageSeed
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DEROctetString(linkageSeed)
    }

}