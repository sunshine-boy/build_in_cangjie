// MTCCertificationAuthorityCertificate.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.MTCCertificationAuthorityCertificate
// 模块: bouncycastle::cert::plants

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1RelativeOID
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::DERUTF8String
use bouncycastle::asn1::plants::MTCObjectIdentifiers
use bouncycastle::asn1::x500::AttributeTypeAndValue
use bouncycastle::asn1::x500::RDN
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::BasicConstraints
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::KeyUsage
use bouncycastle::asn1::x509::MTCCertificationAuthority
use bouncycastle::asn1::x509::SubjectKeyIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::X509v3CertificateBuilder
use std::collection
use std::io
use std::math

class MTCCertificationAuthorityCertificate {

    static public func subjectName(caId: Array<Int8>): X500Name {
    let dotted: String = TrustAnchorIDs.toDottedDecimal(caId)
    let attr: AttributeTypeAndValue = new AttributeTypeAndValue(            MTCObjectIdentifiers.id_rdna_trustAnchorID,            new DERUTF8String(dotted))
    return new X500Name(new RDN[]{new RDN(attr)}
    )
    }

    static public func buildAuthorityExtension(info: MTCCertificationAuthority): Extension {
    return new Extension(EXTENSION_OID, true, info.getEncoded())
    }

    static public func newBuilder(issuer: X500Name, serial: BigInt, notBefore: Date, notAfter: Date, caId: Array<Int8>, cosignerSpki: SubjectPublicKeyInfo, info: MTCCertificationAuthority): X509v3CertificateBuilder {
    let subject: X500Name = subjectName(caId)
    let builder: X509v3CertificateBuilder = X509v3CertificateBuilder(issuer, serial, notBefore, notAfter, subject, cosignerSpki)
    builder.addExtension(buildAuthorityExtension(info))
    builder.addExtension(Extension.keyUsage, true,            new KeyUsage(KeyUsage.keyCertSign))
    builder.addExtension(Extension.basicConstraints, true,            new BasicConstraints(true))
    builder.addExtension(Extension.subjectKeyIdentifier, false,            new SubjectKeyIdentifier(caId))
    return builder
    }

    static public func extractCaId(cert: X509CertificateHolder): Array<Int8> {
    let subject: X500Name = cert.getSubject()
    let rdns: Array<RDN> = subject.getRDNs()
    if (rdns.size != 1)        {
            throw new IOException("CA certificate subject must have exactly one RDN") {
    }
    let atav: Array<AttributeTypeAndValue> = rdns[0].getTypesAndValues()
    if (atav.size != 1)        {
            throw new IOException("CA certificate RDN must have exactly one attribute") {
    }
    if (!MTCObjectIdentifiers.id_rdna_trustAnchorID == atav[0].getType())        {
            throw new IOException("Subject attribute is not id-rdna-trustAnchorID") {
    }
    let value: ASN1Encodable = atav[0].getValue()
    let prim: ASN1Primitive = value.toASN1Primitive()
    if (prim instanceof ASN1RelativeOID)        {
            return TrustAnchorIDs.fromDottedDecimal(((ASN1RelativeOID)prim).getId()) {
    }
    if (prim instanceof ASN1String)        {
            return TrustAnchorIDs.fromDottedDecimal(((ASN1String)prim).getString()) {
    }
    throw new IOException("Unsupported attribute value type: " + prim.type.getName())
    }

    static public func extractAuthorityInfo(cert: X509CertificateHolder): MTCCertificationAuthority {
    let exts: Extensions = cert.getExtensions()
    if (exts == null)        {
            throw new IOException("CA certificate has no extensions") {
    }
    let ext: Extension = exts.getExtension(EXTENSION_OID)
    if (ext == null)        {
            throw new IOException("CA certificate is missing the id-pe-mtcCertificationAuthority extension") {
    }
    if (!ext.isCritical())        {
            throw new IOException("id-pe-mtcCertificationAuthority extension must be critical") {
    }
    return MTCCertificationAuthority.getInstance(ext.getParsedValue())
    }

}