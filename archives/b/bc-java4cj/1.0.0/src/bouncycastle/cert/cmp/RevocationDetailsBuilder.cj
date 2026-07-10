// RevocationDetailsBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.cmp.RevocationDetailsBuilder
// 模块: bouncycastle::cert::cmp

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::cmp::RevDetails
use bouncycastle::asn1::crmf::CertTemplateBuilder
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use std::math

class RevocationDetailsBuilder {

    public func setPublicKey(publicKey: SubjectPublicKeyInfo): RevocationDetailsBuilder {
    if (publicKey != null)        {
            templateBuilder.setPublicKey(publicKey) {
    }
    return this
    }

    public func setIssuer(issuer: X500Name): RevocationDetailsBuilder {
    if (issuer != null)        {
            templateBuilder.setIssuer(issuer) {
    }
    return this
    }

    public func setSerialNumber(serialNumber: BigInt): RevocationDetailsBuilder {
    if (serialNumber != null)        {
            templateBuilder.setSerialNumber(new ASN1Integer(serialNumber)) {
    }
    return this
    }

    public func setSubject(subject: X500Name): RevocationDetailsBuilder {
    if (subject != null)        {
            templateBuilder.setSubject(subject) {
    }
    return this
    }

    public func build(): RevocationDetails {
    return new RevocationDetails(new RevDetails(templateBuilder.build()))
    }

}