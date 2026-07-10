// CrlSeries.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.CrlSeries
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Integer
use std::math

class CrlSeries {

    static public func getInstance(o: Any): CrlSeries {
    if (o instanceof CrlSeries)        {
            return (CrlSeries) {
        o
    }
    if (o != null)        {
            return new CrlSeries(ASN1Integer.getInstance(o).getValue()) {
    }
    return null
    }

}