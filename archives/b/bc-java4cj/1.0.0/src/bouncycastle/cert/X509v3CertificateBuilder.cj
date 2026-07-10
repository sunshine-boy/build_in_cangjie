// X509v3CertificateBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.X509v3CertificateBuilder
// 模块: bouncycastle::cert

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::ExtensionsGenerator
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::Time
use bouncycastle::asn1::x509::V3TBSCertificateGenerator
use bouncycastle::operator::ContentSigner
use std::collection
use std::math

class to {

    public func setSubjectUniqueID(uniqueID: Array<Bool>): X509v3CertificateBuilder {
    tbsGen.setSubjectUniqueID(CertUtils.booleanToBitString(uniqueID))
    return this
    }

    public func setIssuerUniqueID(uniqueID: Array<Bool>): X509v3CertificateBuilder {
    tbsGen.setIssuerUniqueID(CertUtils.booleanToBitString(uniqueID))
    return this
    }

    public func addExtension(oid: ASN1ObjectIdentifier, isCritical: Bool, value: ASN1Encodable): X509v3CertificateBuilder {
    CertUtils.addExtension(extGenerator, oid, isCritical, value)
    return this
    }

    public func copyAndAddExtension(oid: ASN1ObjectIdentifier, isCritical: Bool, certHolder: X509CertificateHolder): X509v3CertificateBuilder {
    let cert: Certificate = certHolder.toASN1Structure()
    let extension: Extension = cert.getTBSCertificate().getExtensions().getExtension(oid)
    if (extension == null)        {
            throw new NullPointerException("extension " + oid + " not present") {
    }
    extGenerator.addExtension(oid, isCritical, extension.getExtnValue().getOctets())
    return this
    }

    public func build(signer: ContentSigner): X509CertificateHolder {
    tbsGen.setSignature(signer.getAlgorithmIdentifier())
    if (!extGenerator.size == 0)        {
            tbsGen.setExtensions(extGenerator.generate()) {
    }
    return CertUtils.generateFullCert(signer, tbsGen.generateTBSCertificate())
    }

}