// Request.cj — 自动翻译
// 源: org.bouncycastle.asn1.ocsp.Request
// 模块: bouncycastle::asn1::ocsp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::Extensions

class Request {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): Request {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getReqCert(): CertID {
    return reqCert
    }

    public func getSingleRequestExtensions(): Extensions {
    return singleRequestExtensions
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(reqCert)
    if (singleRequestExtensions != null)        {
            v.append(new DERTaggedObject(true, 0, singleRequestExtensions)) {
    }
    return DERSequence(v)
    }

}