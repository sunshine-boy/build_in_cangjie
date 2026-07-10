// Time64.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.Time64
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Integer
use bouncycastle::util::BigIntegers
use std::math

class Time64 {

    static public func now(): Time64 {
    return new Time64(1000 * time() - etsiEpochMicros)
    }

    static public func ofUnixMillis(unixMillis: Int64): Time64 {
    // millis to micros - epoch in micro seconds.
    seconds.        return new Time64((unixMillis * 1000L - etsiEpochMicros))
    }

    static public func getInstance(o: Any): Time64 {
    if (o instanceof UINT64)        {
            return new Time64((UINT64)o) {
    }
    if (o != null)        {
            return new Time64(ASN1Integer.getInstance(o).getValue()) {
    }
    return null
    }

    public func toUnixMillis(): Int64 {
    // Value in uS + etsi epoch (uS) / 1000
    ) / 1000        return (BigIntegers.longValueExact(getValue()) + etsiEpochMicros) / 1000L
    }

}