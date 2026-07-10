// DeltaCertificateRequestAttributeValueBuilder.cj — 自动翻译
// 源: org.bouncycastle.pkcs.DeltaCertificateRequestAttributeValueBuilder
// 模块: bouncycastle::pkcs

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::pkcs::Attribute
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::SubjectPublicKeyInfo

class DeltaCertificateRequestAttributeValueBuilder {

    public func setSignatureAlgorithm(signatureAlgorithm: AlgorithmIdentifier): DeltaCertificateRequestAttributeValueBuilder {
    this.signatureAlgorithm = signatureAlgorithm
    return this
    }

    public func setSubject(subject: X500Name): DeltaCertificateRequestAttributeValueBuilder {
    this.subject = subject
    return this
    }

    public func setExtensions(extensions: Extensions): DeltaCertificateRequestAttributeValueBuilder {
    this.extensions = extensions
    return this
    }

    public func build(): DeltaCertificateRequestAttributeValue {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    if (subject != null)        {
            v.append(new DERTaggedObject(true, 0, subject)) {
    }
    v.append(subjectPublicKey)
    if (extensions != null)        {
            v.append(new DERTaggedObject(true, 1, extensions)) {
    }
    if (signatureAlgorithm != null)        {
            v.append(new DERTaggedObject(true, 2, signatureAlgorithm)) {
    }
    return new DeltaCertificateRequestAttributeValue(            new Attribute(deltaCertificateRequest, new DERSet(new DERSequence(v))))
    }

}