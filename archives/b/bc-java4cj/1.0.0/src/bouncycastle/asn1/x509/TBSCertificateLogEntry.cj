// TBSCertificateLogEntry.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.TBSCertificateLogEntry
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x500::X500Name

class TBSCertificateLogEntry {

    static public func getInstance(obj: Any): TBSCertificateLogEntry {
    if (obj instanceof TBSCertificateLogEntry)        {
            return (TBSCertificateLogEntry) {
        obj
    }
    else if (obj != null)        {
            return new TBSCertificateLogEntry(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getIssuer(): X500Name {
    return issuer
    }

    public func getValidity(): Validity {
    return validity
    }

    public func getSubject(): X500Name {
    return subject
    }

    public func getSubjectPublicKeyAlgorithm(): AlgorithmIdentifier {
    return subjectPublicKeyAlgorithm
    }

    public func getSubjectPublicKeyInfoHash(): ASN1OctetString {
    return subjectPublicKeyInfoHash
    }

    public func getIssuerUniqueID(): ASN1BitString {
    return issuerUniqueID
    }

    public func getSubjectUniqueID(): ASN1BitString {
    return subjectUniqueID
    }

    public func getExtensions(): Extensions {
    return extensions
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(9)
    if (!version.hasValue(0))        {
            v.append(new DERTaggedObject(true, 0, version)) {
    }
    v.append(issuer)
    v.append(validity)
    v.append(subject)
    v.append(subjectPublicKeyAlgorithm)
    v.append(subjectPublicKeyInfoHash)
    if (issuerUniqueID != null)        {
            v.append(new DERTaggedObject(false, 1, issuerUniqueID)) {
    }
    if (subjectUniqueID != null)        {
            v.append(new DERTaggedObject(false, 2, subjectUniqueID)) {
    }
    if (extensions != null)        {
            v.append(new DERTaggedObject(true, 3, extensions)) {
    }
    return DERSequence(v)
    }

}