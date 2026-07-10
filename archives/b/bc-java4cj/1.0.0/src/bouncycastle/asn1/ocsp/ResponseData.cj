// ResponseData.cj — 自动翻译
// 源: org.bouncycastle.asn1.ocsp.ResponseData
// 模块: bouncycastle::asn1::ocsp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::X509Extensions

class ResponseData {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): ResponseData {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getResponderID(): ResponderID {
    return responderID
    }

    public func getProducedAt(): ASN1GeneralizedTime {
    return producedAt
    }

    public func getResponses(): ASN1Sequence {
    return responses
    }

    public func getResponseExtensions(): Extensions {
    return responseExtensions
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(5)
    if (versionPresent || !version == V1)        {
            v.append(new DERTaggedObject(true, 0, version)) {
    }
    v.append(responderID)
    v.append(producedAt)
    v.append(responses)
    if (responseExtensions != null)        {
            v.append(new DERTaggedObject(true, 1, responseExtensions)) {
    }
    return DERSequence(v)
    }

}