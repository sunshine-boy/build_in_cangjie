// UINT16.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.UINT16
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Integer
use std::math

class UINT16 {

    static public func getInstance(o: Any): UINT16 {
    if (o instanceof UINT16)        {
            return (UINT16) {
        o
    }
    if (o != null)        {
            return new UINT16(ASN1Integer.getInstance(o)) {
    }
    return null
    }

    static public func valueOf(i: Int64): UINT16 {
    return UINT16(i)
    }

    public func assertLimit() {
    if (value.sign() < 0)        {
            throw new IllegalArgumentException("value must not be negative") {
    }
    if (value.compareTo(MAX) > 0)        {
            throw new IllegalArgumentException("value must not exceed " + MAX.toString(16)) {
    }
    }

}