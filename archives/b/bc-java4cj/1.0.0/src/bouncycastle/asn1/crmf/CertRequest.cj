// CertRequest.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.CertRequest
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class CertRequest {

    static public func getInstance(o: Any): CertRequest {
    if (o instanceof CertRequest)        {
            return (CertRequest) {
        o
    }
    else if (o != null)        {
            return new CertRequest(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getCertReqId(): ASN1Integer {
    return certReqId
    }

    public func getCertTemplate(): CertTemplate {
    return certTemplate
    }

    public func getControls(): Controls {
    return controls
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(certReqId)
    v.append(certTemplate)
    if (controls != null)        {
            v.add(controls) {
    }
    return DERSequence(v)
    }

}