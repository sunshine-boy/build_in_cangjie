// Latitude.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.Latitude
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Integer
use std::math

class Latitude {

    static public func getInstance(o: Any): Latitude {
    if (o instanceof Latitude)        {
            return (Latitude) {
        o
    }
    if (o != null)        {
            return new Latitude(ASN1Integer.getInstance(o)) {
    }
    return null
    }

}