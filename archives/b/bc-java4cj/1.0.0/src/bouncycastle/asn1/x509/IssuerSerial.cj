// IssuerSerial.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.IssuerSerial
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x500::X500Name
use std::math

class IssuerSerial {

    static public func getInstance(obj: Any): IssuerSerial {
    if (obj instanceof IssuerSerial)        {
            return (IssuerSerial) {
        obj
    }
    if (obj != null)        {
            return new IssuerSerial(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getIssuer(): GeneralNames {
    return issuer
    }

    public func getSerial(): ASN1Integer {
    return serial
    }

    public func getIssuerUID(): ASN1BitString {
    return issuerUID
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(issuer)
    v.append(serial)
    if (issuerUID != null)        {
            v.add(issuerUID) {
    }
    return DERSequence(v)
    }

}