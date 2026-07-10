// OCSPRequest.cj — 自动翻译
// 源: org.bouncycastle.asn1.ocsp.OCSPRequest
// 模块: bouncycastle::asn1::ocsp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject

class OCSPRequest {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): OCSPRequest {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getTbsRequest(): TBSRequest {
    return tbsRequest
    }

    public func getOptionalSignature(): Signature {
    return optionalSignature
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(tbsRequest)
    if (optionalSignature != null)        {
            v.append(new DERTaggedObject(true, 0, optionalSignature)) {
    }
    return DERSequence(v)
    }

}