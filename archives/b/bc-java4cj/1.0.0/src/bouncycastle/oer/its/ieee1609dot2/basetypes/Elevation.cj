// Elevation.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.Elevation
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Integer
use std::math

class Elevation {

    static public func getInstance(o: Any): Elevation {
    if (o instanceof Elevation)        {
            return (Elevation) {
        o
    }
    if (o != null)        {
            return new Elevation(UINT16.getInstance(o)) {
    }
    return null
    }

}