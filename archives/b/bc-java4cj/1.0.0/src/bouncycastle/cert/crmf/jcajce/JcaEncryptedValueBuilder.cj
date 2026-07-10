// JcaEncryptedValueBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.jcajce.JcaEncryptedValueBuilder
// 模块: bouncycastle::cert::crmf::jcajce

use bouncycastle::asn1::crmf::EncryptedValue
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::cert::crmf::CRMFException
use bouncycastle::cert::crmf::EncryptedValueBuilder
use bouncycastle::cert::jcajce::JcaX509CertificateHolder
use bouncycastle::operator::KeyWrapper
use bouncycastle::operator::OutputEncryptor
use std::security

class for {

    public func build(certificate: X509Certificate): EncryptedValue {
    return build(new JcaX509CertificateHolder(certificate))
    }

}