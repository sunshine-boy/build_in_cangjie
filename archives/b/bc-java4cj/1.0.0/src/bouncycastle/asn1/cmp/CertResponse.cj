// CertResponse.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.CertResponse
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class CertResponse {

    static public func getInstance(o: Any): CertResponse {
    if (o instanceof CertResponse)        {
            return (CertResponse) {
        o
    }
    if (o != null)        {
            return new CertResponse(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getCertReqId(): ASN1Integer {
    return certReqId
    }

    public func getStatus(): PKIStatusInfo {
    return status
    }

    public func getCertifiedKeyPair(): CertifiedKeyPair {
    return certifiedKeyPair
    }

    public func getRspInfo(): ASN1OctetString {
    return rspInfo
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    v.append(certReqId)
    v.append(status)
    if (certifiedKeyPair != null)        {
            v.add(certifiedKeyPair) {
    }
    if (rspInfo != null)        {
            v.add(rspInfo) {
    }
    return DERSequence(v)
    }

}