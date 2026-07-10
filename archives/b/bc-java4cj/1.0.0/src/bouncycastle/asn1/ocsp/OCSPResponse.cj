// OCSPResponse.cj — 自动翻译
// 源: org.bouncycastle.asn1.ocsp.OCSPResponse
// 模块: bouncycastle::asn1::ocsp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject

class OCSPResponse {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): OCSPResponse {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getResponseStatus(): OCSPResponseStatus {
    return responseStatus
    }

    public func getResponseBytes(): ResponseBytes {
    return responseBytes
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(responseStatus)
    if (responseBytes != null)        {
            v.append(new DERTaggedObject(true, 0, responseBytes)) {
    }
    return DERSequence(v)
    }

}