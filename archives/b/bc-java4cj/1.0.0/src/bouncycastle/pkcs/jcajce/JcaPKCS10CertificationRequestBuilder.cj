// JcaPKCS10CertificationRequestBuilder.cj — 自动翻译
// 源: org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder
// 模块: bouncycastle::pkcs::jcajce

use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::operator::ContentSigner
use bouncycastle::pkcs::PKCS10CertificationRequest
use bouncycastle::pkcs::PKCS10CertificationRequestBuilder
use std::security

class JcaPKCS10CertificationRequestBuilder {

    public func build(signer: ContentSigner, altPublicKey: PublicKey, altSigner: ContentSigner): PKCS10CertificationRequest {
    return super.build(signer, SubjectPublicKeyInfo.getInstance(altPublicKey.getEncoded()), altSigner)
    }

}