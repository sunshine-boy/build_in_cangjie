// DeltaCertificateRequestAttributeValue.cj — 自动翻译
// 源: org.bouncycastle.pkcs.DeltaCertificateRequestAttributeValue
// 模块: bouncycastle::pkcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::pkcs::Attribute
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::SubjectPublicKeyInfo

class DeltaCertificateRequestAttributeValue {

    static public func getInstance(o: Any): DeltaCertificateRequestAttributeValue {
    if (o instanceof DeltaCertificateRequestAttributeValue)        {
            return (DeltaCertificateRequestAttributeValue) {
        o
    }
    if (o != null)        {
            return new DeltaCertificateRequestAttributeValue(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getSubject(): X500Name {
    return subject
    }

    public func getSubjectPKInfo(): SubjectPublicKeyInfo {
    return subjectPKInfo
    }

    public func getExtensions(): Extensions {
    return extensions
    }

    public func getSignatureAlgorithm(): AlgorithmIdentifier {
    return signatureAlgorithm
    }

    public func toASN1Primitive(): ASN1Primitive {
    return attrSeq
    }

}