// Duration.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.Duration
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject

class Duration {

    static public func getInstance(o: Any): Duration {
    if (o instanceof Duration)        {
            return (Duration) {
        o
    }
    if (o != null)        {
            return new Duration(ASN1TaggedObject.getContextInstance(o)) {
    }
    return null
    }

    static public func years(value: UINT16): Duration {
    return Duration(years, value)
    }

    static public func sixtyHours(value: UINT16): Duration {
    return Duration(sixtyHours, value)
    }

    static public func hours(value: UINT16): Duration {
    return Duration(hours, value)
    }

    static public func minutes(value: UINT16): Duration {
    return Duration(minutes, value)
    }

    static public func seconds(value: UINT16): Duration {
    return Duration(seconds, value)
    }

    static public func milliseconds(value: UINT16): Duration {
    return Duration(milliseconds, value)
    }

    static public func microseconds(value: UINT16): Duration {
    return Duration(microseconds, value)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, duration)
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getDuration(): UINT16 {
    return duration
    }

    public func toString(): String {
    match (choice) {
        case microseconds =>
        return duration.value + "uS"
        case milliseconds =>
        return duration.value + "mS"
        case seconds =>
        return duration.value + " seconds"
        case minutes =>
        return duration.value + " minute"
        case hours =>
        return duration.value + " hours"
        case sixtyHours =>
        return duration.value + " sixty hours"
        case years =>
        return duration.value + " years"
    }
    }

}