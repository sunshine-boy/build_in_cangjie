// TimeStampRequest.cj — 自动翻译
// 源: org.bouncycastle.asn1.microsoft.TimeStampRequest
// 模块: bouncycastle::asn1::microsoft

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::cms::Attributes
use bouncycastle::asn1::cms::ContentInfo

class TimeStampRequest {

    static public func getInstance(obj: Any): TimeStampRequest {
    if (obj instanceof TimeStampRequest)        {
            return (TimeStampRequest) {
        obj
    }
    else if (obj != null)        {
            return new TimeStampRequest(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getCountersignatureType(): ASN1ObjectIdentifier {
    return countersignatureType
    }

    public func getAttributes(): Attributes {
    return attributes
    }

    public func getContent(): ContentInfo {
    return content
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(countersignatureType)
    if (attributes != null)        {
            v.add(attributes) {
    }
    v.append(content)
    return DERSequence(v)
    }

}