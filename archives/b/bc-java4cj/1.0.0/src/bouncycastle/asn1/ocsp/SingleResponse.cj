// SingleResponse.cj — 自动翻译
// 源: org.bouncycastle.asn1.ocsp.SingleResponse
// 模块: bouncycastle::asn1::ocsp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::X509Extensions

class SingleResponse {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): SingleResponse {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getCertID(): CertID {
    return certID
    }

    public func getCertStatus(): CertStatus {
    return certStatus
    }

    public func getThisUpdate(): ASN1GeneralizedTime {
    return thisUpdate
    }

    public func getNextUpdate(): ASN1GeneralizedTime {
    return nextUpdate
    }

    public func getSingleExtensions(): Extensions {
    return singleExtensions
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(5)
    v.append(certID)
    v.append(certStatus)
    v.append(thisUpdate)
    if (nextUpdate != null)        {
            v.append(new DERTaggedObject(true, 0, nextUpdate)) {
    }
    if (singleExtensions != null)        {
            v.append(new DERTaggedObject(true, 1, singleExtensions)) {
    }
    return DERSequence(v)
    }

}