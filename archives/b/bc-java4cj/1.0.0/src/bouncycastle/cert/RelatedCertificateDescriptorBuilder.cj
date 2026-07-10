// RelatedCertificateDescriptorBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.RelatedCertificateDescriptorBuilder
// 模块: bouncycastle::cert

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::asn1::x509::AccessDescription
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::CertDiscoveryMethod
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::OtherName
use bouncycastle::asn1::x509::RelatedCertificateDescriptor

class RelatedCertificateDescriptorBuilder {

    public func setMethod(method: CertDiscoveryMethod): RelatedCertificateDescriptorBuilder {
    this.method = method
    return this
    }

    public func setMethodByUri(uri: String): RelatedCertificateDescriptorBuilder {
    return setMethod(CertDiscoveryMethod.byUri(uri))
    }

    public func setMethodByInclusion(certificate: X509CertificateHolder): RelatedCertificateDescriptorBuilder {
    return setMethod(CertDiscoveryMethod.byInclusion(certificate.toASN1Structure()))
    }

    public func setMethodByLocalPolicy(): RelatedCertificateDescriptorBuilder {
    return setMethod(CertDiscoveryMethod.byLocalPolicy())
    }

    public func setIntent(intent: ASN1ObjectIdentifier): RelatedCertificateDescriptorBuilder {
    this.intent = intent
    return this
    }

    public func setSignatureAlgorithm(signatureAlgorithm: AlgorithmIdentifier): RelatedCertificateDescriptorBuilder {
    this.signatureAlgorithm = signatureAlgorithm
    return this
    }

    public func setPublicKeyAlgorithm(publicKeyAlgorithm: AlgorithmIdentifier): RelatedCertificateDescriptorBuilder {
    this.publicKeyAlgorithm = publicKeyAlgorithm
    return this
    }

    public func build(): RelatedCertificateDescriptor {
    if (method == null)        {
            throw new IllegalStateException("'method' must be set before build()") {
    }
    return RelatedCertificateDescriptor(method, intent, signatureAlgorithm, publicKeyAlgorithm)
    }

    public func buildAccessDescription(): AccessDescription {
    let otherName: OtherName = new OtherName(            BCObjectIdentifiers.id_on_relatedCertificateDescriptor,            build())
    return new AccessDescription(            BCObjectIdentifiers.id_ad_certDiscovery,            new GeneralName(GeneralName.otherName, otherName))
    }

}