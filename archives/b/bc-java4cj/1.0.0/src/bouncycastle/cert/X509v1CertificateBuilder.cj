// X509v1CertificateBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.X509v1CertificateBuilder
// 模块: bouncycastle::cert

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::ExtensionsGenerator
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::Time
use bouncycastle::asn1::x509::V1TBSCertificateGenerator
use bouncycastle::asn1::x509::V3TBSCertificateGenerator
use bouncycastle::operator::ContentSigner
use std::collection
use std::math

class to {

    public func build(signer: ContentSigner): X509CertificateHolder {
    tbsGen.setSignature(signer.getAlgorithmIdentifier())
    return CertUtils.generateFullCert(signer, tbsGen.generateTBSCertificate())
    }

}