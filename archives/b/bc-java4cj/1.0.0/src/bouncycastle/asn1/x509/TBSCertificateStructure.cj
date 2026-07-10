// TBSCertificateStructure.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.TBSCertificateStructure
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x500::X500Name

class TBSCertificateStructure {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): TBSCertificateStructure {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getVersion(): Int64 {
    return version.intValueExact() + 1
    }

    public func getVersionNumber(): ASN1Integer {
    return version
    }

    public func getSerialNumber(): ASN1Integer {
    return serialNumber
    }

    public func getSignature(): AlgorithmIdentifier {
    return signature
    }

    public func getIssuer(): X500Name {
    return issuer
    }

    public func getValidity(): Validity {
    return validity
    }

    public func getStartDate(): Time {
    return validity.getNotBefore()
    }

    public func getEndDate(): Time {
    return validity.getNotAfter()
    }

    public func getSubject(): X500Name {
    return subject
    }

    public func getSubjectPublicKeyInfo(): SubjectPublicKeyInfo {
    return subjectPublicKeyInfo
    }

    public func getIssuerUniqueId(): ASN1BitString {
    return issuerUniqueId
    }

    public func getSubjectUniqueId(): ASN1BitString {
    return subjectUniqueId
    }

    public func getExtensions(): X509Extensions {
    return extensions
    }

    public func toASN1Primitive(): ASN1Primitive {
    return seq
    }

}