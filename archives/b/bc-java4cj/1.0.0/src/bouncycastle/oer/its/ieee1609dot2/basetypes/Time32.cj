// Time32.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.Time32
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Integer
use std::collection
use std::math

class Time32 {

    static public func now(): Time32 {
    return ofUnixMillis(time())
    }

    static public func ofUnixMillis(unixMillis: Int64): Time32 {
    return new Time32((unixMillis - etsiEpochMillis) / 1000)
    }

    static public func getInstance(o: Any): Time32 {
    if (o instanceof UINT32)        {
            return new Time32((UINT32)o) {
    }
    if (o != null)        {
            return new Time32(ASN1Integer.getInstance(o).getValue()) {
    }
    return null
    }

    public func toUnixMillis(): Int64 {
    return (getValue().longValue() * 1000L) + etsiEpochMillis
    }

    public func toString(): String {
    return new Date(toUnixMillis()).toString()
    }

}