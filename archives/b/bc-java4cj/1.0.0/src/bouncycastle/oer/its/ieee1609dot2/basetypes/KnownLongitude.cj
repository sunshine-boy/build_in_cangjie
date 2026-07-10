// KnownLongitude.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.KnownLongitude
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Integer
use std::math

class KnownLongitude {

    static public func getInstance(o: Any): KnownLongitude {
    if (o instanceof KnownLongitude)        {
            return (KnownLongitude) {
        o
    }
    if (o != null)        {
            return new KnownLongitude(ASN1Integer.getInstance(o)) {
    }
    return null
    }

}