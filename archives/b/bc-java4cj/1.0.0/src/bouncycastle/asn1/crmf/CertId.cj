// CertId.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.CertId
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::GeneralName
use std::math

class CertId {

    static public func getInstance(o: Any): CertId {
    if (o instanceof CertId)        {
            return (CertId) {
        o
    }
    if (o != null)        {
            return new CertId(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getIssuer(): GeneralName {
    return issuer
    }

    public func getSerialNumber(): ASN1Integer {
    return serialNumber
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(issuer, serialNumber)
    }

}