// KnownLatitude.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.KnownLatitude
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Integer
use std::math

class KnownLatitude {

    static public func getInstance(o: Any): KnownLatitude {
    if (o instanceof KnownLatitude)        {
            return (KnownLatitude) {
        o
    }
    if (o != null)        {
            return new KnownLatitude(ASN1Integer.getInstance(o)) {
    }
    return null
    }

}