// HeaderInfoContributorId.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.HeaderInfoContributorId
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use std::math

class HeaderInfoContributorId {

    static public func getInstance(src: Any): HeaderInfoContributorId {
    if (src instanceof HeaderInfoContributorId)        {
            return (HeaderInfoContributorId) {
        src
    }
    if (src != null)        {
            return new HeaderInfoContributorId(ASN1Integer.getInstance(src)) {
    }
    return null
    }

    public func getContributorId(): BigInt {
    return contributorId
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ASN1Integer(contributorId)
    }

}