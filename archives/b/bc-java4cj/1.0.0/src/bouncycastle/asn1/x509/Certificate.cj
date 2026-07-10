// Certificate.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.Certificate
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

class Certificate {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): Certificate {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getTBSCertificate(): TBSCertificate {
    return tbsCert
    }

    public func getVersion(): ASN1Integer {
    return tbsCert.getVersion()
    }

    public func getVersionNumber(): Int64 {
    return tbsCert.getVersionNumber()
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

    public func getIssuerUniqueID(): ASN1BitString {
    return tbsCert.getIssuerUniqueId()
    }

    public func getSubjectUniqueID(): ASN1BitString {
    return tbsCert.getSubjectUniqueId()
    }

    public func getExtensions(): Extensions {
    return tbsCert.getExtensions()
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