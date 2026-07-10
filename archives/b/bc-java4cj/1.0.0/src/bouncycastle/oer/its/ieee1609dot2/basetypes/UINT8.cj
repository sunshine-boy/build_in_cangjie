// UINT8.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.UINT8
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Integer
use std::math

class UINT8 {

    static public func getInstance(o: Any): UINT8 {
    if (o instanceof UINT8)        {
            return (UINT8) {
        o
    }
    if (o != null)        {
            return new UINT8(ASN1Integer.getInstance(o)) {
    }
    return null
    }

    public func assertLimit() {
    if (value.sign() < 0)        {
            throw new IllegalArgumentException("value must not be negative") {
    }
    if (value.compareTo(MAX) > 0)        {
            throw new IllegalArgumentException("value 0x" + value.toString(16) + "  must not exceed 0x" + MAX.toString(16)) {
    }
    }

}