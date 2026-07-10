// JcaCertificateRequestMessageBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.jcajce.JcaCertificateRequestMessageBuilder
// 模块: bouncycastle::cert::crmf::jcajce

use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::cert::crmf::CertificateRequestMessageBuilder
use std::math
use std::security

class JcaCertificateRequestMessageBuilder {

    public func setPublicKey(publicKey: PublicKey): JcaCertificateRequestMessageBuilder {
    setPublicKey(SubjectPublicKeyInfo.getInstance(publicKey.getEncoded()))
    return this
    }

}