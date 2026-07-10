// UINT64.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.UINT64
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Integer
use std::math

class UINT64 {

    static public func getInstance(o: Any): UINT64 {
    if (o instanceof UINT64)        {
            return (UINT64) {
        o
    }
    if (o != null)        {
            return new UINT64(ASN1Integer.getInstance(o)) {
    }
    return null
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