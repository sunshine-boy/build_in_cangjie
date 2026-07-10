// CertAnnContent.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.CertAnnContent
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::x509::AttributeCertificate
use bouncycastle::asn1::x509::Certificate
use bouncycastle::util::Exceptions
use std::io

class CertAnnContent {

    static public func getInstance(ato: ASN1TaggedObject, isExplicit: Bool): CMPCertificate {
    if (ato != null)        {
            if (isExplicit)
            {
                return CertAnnContent.getInstance(ato.getExplicitBaseObject());
            }
            else
            {
                throw new IllegalArgumentException("tag must be explicit") {
        ;
            }
    }
    return null
    }

}