// IssuerAndSerialNumber.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.IssuerAndSerialNumber
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::X509CertificateStructure
use bouncycastle::asn1::x509::X509Name
use std::math

class IssuerAndSerialNumber {

    static public func getInstance(obj: Any): IssuerAndSerialNumber {
    if (obj instanceof IssuerAndSerialNumber)        {
            return (IssuerAndSerialNumber) {
        obj
    }
    else if (obj != null)        {
            return new IssuerAndSerialNumber(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getName(): X500Name {
    return name
    }

    public func getSerialNumber(): ASN1Integer {
    return serialNumber
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(name, serialNumber)
    }

}