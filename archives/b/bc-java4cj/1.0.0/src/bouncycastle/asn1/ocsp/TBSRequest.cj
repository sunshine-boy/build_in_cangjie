// TBSRequest.cj — 自动翻译
// 源: org.bouncycastle.asn1.ocsp.TBSRequest
// 模块: bouncycastle::asn1::ocsp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::X509Extensions

class TBSRequest {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): TBSRequest {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getRequestorName(): GeneralName {
    return requestorName
    }

    public func getRequestList(): ASN1Sequence {
    return requestList
    }

    public func getRequestExtensions(): Extensions {
    return requestExtensions
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    //
    //
    // if default don't include - unless explicitly provided. Not strictly correct
    // but required for some requests
    //
    correctrequests      //        if (!version == V1 || versionSet)        {
            v.append(new DERTaggedObject(true, 0, version));
        }
    if (requestorName != null)        {
            v.append(new DERTaggedObject(true, 1, requestorName)) {
    }
    v.append(requestList)
    if (requestExtensions != null)        {
            v.append(new DERTaggedObject(true, 2, requestExtensions)) {
    }
    return DERSequence(v)
    }

}