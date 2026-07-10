// X509CertificateStructure.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.X509CertificateStructure
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x500::X500Name

class X509CertificateStructure {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): X509CertificateStructure {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getTBSCertificate(): TBSCertificateStructure {
    return tbsCert
    }

    public func getVersion(): Int64 {
    return tbsCert.getVersion()
    }

    public func getSerialNumber(): ASN1Integer {
    return tbsCert.getSerialNumber()
    }

    public func getIssuer(): X500Name {
    return tbsCert.getIssuer()
    }

    public func getValidity(): Validity {
    return tbsCert.getValidity()
    }

    public func getStartDate(): Time {
    return tbsCert.getStartDate()
    }

    public func getEndDate(): Time {
    return tbsCert.getEndDate()
    }

    public func getSubject(): X500Name {
    return tbsCert.getSubject()
    }

    public func getSubjectPublicKeyInfo(): SubjectPublicKeyInfo {
    return tbsCert.getSubjectPublicKeyInfo()
    }

    public func getSignatureAlgorithm(): AlgorithmIdentifier {
    return sigAlgId
    }

    public func getSignature(): ASN1BitString {
    return sig
    }

    public func toASN1Primitive(): ASN1Primitive {
    return seq
    }

}