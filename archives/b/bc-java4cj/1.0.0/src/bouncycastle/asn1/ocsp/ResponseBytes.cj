// ResponseBytes.cj — 自动翻译
// 源: org.bouncycastle.asn1.ocsp.ResponseBytes
// 模块: bouncycastle::asn1::ocsp

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence

class ResponseBytes {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): ResponseBytes {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getResponseType(): ASN1ObjectIdentifier {
    return responseType
    }

    public func getResponse(): ASN1OctetString {
    return response
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(responseType, response)
    }

}