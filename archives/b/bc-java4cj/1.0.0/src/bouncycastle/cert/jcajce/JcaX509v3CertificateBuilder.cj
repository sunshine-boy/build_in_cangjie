// JcaX509v3CertificateBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
// 模块: bouncycastle::cert::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::Time
use bouncycastle::cert::X509v3CertificateBuilder
use std::collection
use std::math
use std::security

class to {

    public func copyAndAddExtension(oid: ASN1ObjectIdentifier, critical: Bool, certificate: X509Certificate): JcaX509v3CertificateBuilder {
    this.copyAndAddExtension(oid, critical, new JcaX509CertificateHolder(certificate))
    return this
    }

}