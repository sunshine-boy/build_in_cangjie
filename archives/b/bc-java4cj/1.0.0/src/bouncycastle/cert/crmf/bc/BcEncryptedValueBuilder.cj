// BcEncryptedValueBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.bc.BcEncryptedValueBuilder
// 模块: bouncycastle::cert::crmf::bc

use bouncycastle::asn1::crmf::EncryptedValue
use bouncycastle::cert::crmf::CRMFException
use bouncycastle::cert::crmf::EncryptedValueBuilder
use bouncycastle::cert::jcajce::JcaX509CertificateHolder
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::util::PrivateKeyInfoFactory
use bouncycastle::operator::KeyWrapper
use bouncycastle::operator::OutputEncryptor
use std::io
use std::security

class for {

    public func build(certificate: X509Certificate): EncryptedValue {
    return build(new JcaX509CertificateHolder(certificate))
    }

}