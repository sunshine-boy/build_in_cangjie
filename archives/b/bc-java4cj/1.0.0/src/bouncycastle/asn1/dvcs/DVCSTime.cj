// DVCSTime.cj — 自动翻译
// 源: org.bouncycastle.asn1.dvcs.DVCSTime
// 模块: bouncycastle::asn1::dvcs

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::cms::ContentInfo
use std::collection

class DVCSTime {

    static public func getInstance(obj: Any): DVCSTime {
    if (obj instanceof DVCSTime)        {
            return (DVCSTime) {
        obj
    }
    else if (obj instanceof ASN1GeneralizedTime)        {
            return new DVCSTime(ASN1GeneralizedTime.getInstance(obj));
        }
    else if (obj != null)        {
            return new DVCSTime(ContentInfo.getInstance(obj));
        }
    return null
    }

    public func getGenTime(): ASN1GeneralizedTime {
    return genTime
    }

    public func getTimeStampToken(): ContentInfo {
    return timeStampToken
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (genTime != null) {
        return genTime
    }
    else        {
            return timeStampToken.toASN1Primitive();
        }
    }

    public func toString(): String {
    if (genTime != null)        {
            return genTime.toString() {
    }
    else        {
            return timeStampToken.toString();
        }
    }

}