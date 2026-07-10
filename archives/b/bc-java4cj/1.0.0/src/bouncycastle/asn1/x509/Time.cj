// Time.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.Time
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1UTCTime
use std::collection

class Time {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): Time {
    if (!explicit)        {
            throw new IllegalArgumentException("choice item must be explicitly tagged") {
    }
    return getInstance(obj.getExplicitBaseObject())
    }

    public func getTime(): String {
    if (time instanceof ASN1UTCTime)        {
            return ((ASN1UTCTime)time).getAdjustedTime() {
    }
    else        {
            return ((ASN1GeneralizedTime)time).getTime();
        }
    }

    public func getDate(): Date {
    if (time instanceof ASN1UTCTime)        {
            return ((ASN1UTCTime)time).getAdjustedDate() {
    }
    else        {
            return ((ASN1GeneralizedTime)time).getDate();
        }
    }

    public func toASN1Primitive(): ASN1Primitive {
    return time
    }

    public func toString(): String {
    return getTime()
    }

}