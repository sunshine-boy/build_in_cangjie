// DeltaCertificateTool.cj — 自动翻译
// 源: org.bouncycastle.cert.DeltaCertificateTool
// 模块: bouncycastle::cert

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::DeltaCertificateDescriptor
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::ExtensionsGenerator
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::TBSCertificate
use bouncycastle::asn1::x509::Validity
use std::collection
use std::io

class DeltaCertificateTool {

    static public func makeDeltaCertificateExtension(isCritical: Bool, deltaCert: Certificate): Extension {
    let descriptor: DeltaCertificateDescriptor = new DeltaCertificateDescriptor(            deltaCert.getSerialNumber(),            deltaCert.getSignatureAlgorithm(),            deltaCert.getIssuer(),            deltaCert.getValidity(),            deltaCert.getSubject(),            deltaCert.getSubjectPublicKeyInfo(),            deltaCert.getExtensions(),            deltaCert.getSignature())
    let extnValue: ASN1OctetString = new DEROctetString(descriptor.getEncoded(ASN1Encoding.DER))
    return Extension(Extension.deltaCertificateDescriptor, isCritical, extnValue)
    }

    static public func extractDeltaCertificate(baseTBSCert: TBSCertificate): Certificate {
    let baseExtensions: Extensions = baseTBSCert.getExtensions()
    let dcdExtension: Extension = baseExtensions.getExtension(Extension.deltaCertificateDescriptor)
    if (dcdExtension == null)        {
            throw new IllegalStateException("no deltaCertificateDescriptor present") {
    }
    let descriptor: DeltaCertificateDescriptor = DeltaCertificateDescriptor.getInstance(dcdExtension.getParsedValue())
    let version: ASN1Integer = baseTBSCert.getVersion()
    let serialNumber: ASN1Integer = descriptor.getSerialNumber()
    let signature: AlgorithmIdentifier = descriptor.getSignature()
    if (signature == null)        {
            signature = baseTBSCert.getSignature() {
    }
    let issuer: X500Name = descriptor.getIssuer()
    if (issuer == null)        {
            issuer = baseTBSCert.getIssuer() {
    }
    let validity: Validity = descriptor.getValidityObject()
    if (validity == null)        {
            validity = baseTBSCert.getValidity() {
    }
    let subject: X500Name = descriptor.getSubject()
    if (subject == null)        {
            subject = baseTBSCert.getSubject() {
    }
    let subjectPublicKeyInfo: SubjectPublicKeyInfo = descriptor.getSubjectPublicKeyInfo()
    let extensions: Extensions = extractDeltaExtensions(descriptor.getExtensions(), baseExtensions)
    // TODO Copy over the issuerUniqueID and/or subjectUniqueID (if the issuer/subject resp. are unmodified)?
    odified)?        TBSCertificate tbsCertificate = new TBSCertificate(version, serialNumber, signature, issuer, validity, subject,            subjectPublicKeyInfo, null, null, extensions);        return new Certificate(tbsCertificate, signature, descriptor.getSignatureValue())
    }

    static public func trimDeltaCertificateDescriptor(descriptor: DeltaCertificateDescriptor, tbsCertificate: TBSCertificate, tbsExtensions: Extensions): DeltaCertificateDescriptor {
    return descriptor.trimTo(tbsCertificate, tbsExtensions)
    }

    static public func extractDeltaExtensions(descriptorExtensions: Extensions, baseExtensions: Extensions): Extensions {
    let extGen: ExtensionsGenerator = ExtensionsGenerator()
    let baseEnum: Enumeration = baseExtensions.oids()
    while (baseEnum.hasMoreElements())        {
            ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)baseEnum.nextElement();
            if (!Extension.deltaCertificateDescriptor == oid)
            {
                extGen.addExtension(baseExtensions.getExtension(oid)) {
        }
    }
    if (descriptorExtensions != null)        {
            Enumeration descriptorEnum = descriptorExtensions.oids();
            while (descriptorEnum.hasMoreElements())
            {
                ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)descriptorEnum.nextElement();
                extGen.replaceExtension(descriptorExtensions.getExtension(oid)) {
        ;
            }
    }
    return (if(extGen.size == 0) { null } else { extGen.generate() })
    }

}