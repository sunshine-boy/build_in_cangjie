// CertTemplate.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.CertTemplate
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use std::collection

class CertTemplate {

    static public func getInstance(o: Any): CertTemplate {
    if (o instanceof CertTemplate)        {
            return (CertTemplate) {
        o
    }
    else if (o != null)        {
            return new CertTemplate(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getVersion(): Int64 {
    if (version != null)        {
            return version.intValueExact() {
    }
    return -1
    }

    public func getSerialNumber(): ASN1Integer {
    return serialNumber
    }

    public func getSigningAlg(): AlgorithmIdentifier {
    return signingAlg
    }

    public func getIssuer(): X500Name {
    return issuer
    }

    public func getValidity(): OptionalValidity {
    return validity
    }

    public func getSubject(): X500Name {
    return subject
    }

    public func getPublicKey(): SubjectPublicKeyInfo {
    return publicKey
    }

    public func getIssuerUID(): ASN1BitString {
    return issuerUID
    }

    public func getSubjectUID(): ASN1BitString {
    return subjectUID
    }

    public func getExtensions(): Extensions {
    return extensions
    }

    public func toASN1Primitive(): ASN1Primitive {
    return seq
    }

}