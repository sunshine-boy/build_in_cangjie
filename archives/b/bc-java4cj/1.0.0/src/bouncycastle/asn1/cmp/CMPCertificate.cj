// CMPCertificate.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.CMPCertificate
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AttributeCertificate
use bouncycastle::asn1::x509::Certificate
use std::io

class CMPCertificate {

    static public func getInstance(ato: ASN1TaggedObject, isExplicit: Bool): CMPCertificate {
    if (ato != null)        {
            if (isExplicit)
            {
                return CMPCertificate.getInstance(ato.getExplicitBaseObject());
            }
            else
            {
                throw new IllegalArgumentException("tag must be explicit") {
        ;
            }
    }
    return null
    }

    public func isX509v3PKCert(): Bool {
    return x509v3PKCert != null
    }

    public func getX509v3PKCert(): Certificate {
    return x509v3PKCert
    }

    public func getX509v2AttrCert(): AttributeCertificate {
    return AttributeCertificate.getInstance(otherCert)
    }

    public func getOtherCertTag(): Int64 {
    return otherTagValue
    }

    public func getOtherCert(): ASN1Object {
    return otherCert
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (otherCert != null)        {        // explicit following CMP conventions
            return new DERTaggedObject(true, otherTagValue, otherCert) {
    }
    return x509v3PKCert.toASN1Primitive()
    }

}