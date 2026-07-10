// Longitude.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.Longitude
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Integer
use std::math

class Longitude {

    static public func getInstance(o: Any): Longitude {
    if (o instanceof Longitude)        {
            return (Longitude) {
        o
    }
    if (o != null)        {
            return new Longitude(ASN1Integer.getInstance(o)) {
    }
    return null
    }

}