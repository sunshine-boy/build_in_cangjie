// CertStatus.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.CertStatus
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1Util
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::math

class CertStatus {

    static public func getInstance(o: Any): CertStatus {
    if (o instanceof CertStatus)        {
            return (CertStatus) {
        o
    }
    if (o != null)        {
            return new CertStatus(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getCertHash(): ASN1OctetString {
    return certHash
    }

    public func getCertReqId(): ASN1Integer {
    return certReqId
    }

    public func getStatusInfo(): PKIStatusInfo {
    return statusInfo
    }

    public func getHashAlg(): AlgorithmIdentifier {
    return hashAlg
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    v.append(certHash)
    v.append(certReqId)
    if (statusInfo != null)        {
            v.add(statusInfo) {
    }
    if (hashAlg != null)        {
            v.append(new DERTaggedObject(true, 0, hashAlg)) {
    }
    return DERSequence(v)
    }

}