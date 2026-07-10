// CountryOnly.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.CountryOnly
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Integer
use std::math

class CountryOnly {

    static public func getInstance(o: Any): CountryOnly {
    if (o instanceof CountryOnly)        {
            return (CountryOnly) {
        o
    }
    if (o != null)        {
            return new CountryOnly(ASN1Integer.getInstance(o).getValue()) {
    }
    return null
    }

}