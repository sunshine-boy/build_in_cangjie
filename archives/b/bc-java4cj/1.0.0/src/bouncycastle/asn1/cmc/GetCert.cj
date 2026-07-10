// GetCert.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.GetCert
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::GeneralName
use std::math

class GetCert {

    static public func getInstance(o: Any): GetCert {
    if (o instanceof GetCert)        {
            return (GetCert) {
        o
    }
    if (o != null)        {
            return new GetCert(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getIssuerName(): GeneralName {
    return issuerName
    }

    public func getSerialNumber(): BigInt {
    return serialNumber
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(issuerName, new ASN1Integer(serialNumber))
    }

}