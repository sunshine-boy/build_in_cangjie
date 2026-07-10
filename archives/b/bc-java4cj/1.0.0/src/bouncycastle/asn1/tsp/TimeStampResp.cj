// TimeStampResp.cj — 自动翻译
// 源: org.bouncycastle.asn1.tsp.TimeStampResp
// 模块: bouncycastle::asn1::tsp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::cmp::PKIStatusInfo
use bouncycastle::asn1::cms::ContentInfo
use std::collection

class TimeStampResp {

    static public func getInstance(o: Any): TimeStampResp {
    if (o instanceof TimeStampResp)        {
            return (TimeStampResp) {
        o
    }
    else if (o != null)        {
            return new TimeStampResp(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getStatus(): PKIStatusInfo {
    return pkiStatusInfo
    }

    public func getTimeStampToken(): ContentInfo {
    return timeStampToken
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(pkiStatusInfo)
    if (timeStampToken != null)        {
            v.add(timeStampToken) {
    }
    return DERSequence(v)
    }

}