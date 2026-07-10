// SCVPReqRes.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.SCVPReqRes
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject

class SCVPReqRes {

    static public func getInstance(obj: Any): SCVPReqRes {
    if (obj instanceof SCVPReqRes)        {
            return (SCVPReqRes) {
        obj
    }
    else if (obj != null)        {
            return new SCVPReqRes(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): SCVPReqRes {
    return new SCVPReqRes(ASN1Sequence.getTagged(taggedObject, declaredExplicit))
    }

    public func getRequest(): ContentInfo {
    return request
    }

    public func getResponse(): ContentInfo {
    return response
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (request == null)        {
            return new DERSequence(response) {
    }
    return new DERSequence(new DERTaggedObject(true, 0, request), response)
    }

}