// JceKeyTransRecipientInfoGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cms::IssuerAndSerialNumber
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::jcajce::JcaX509CertificateHolder
use bouncycastle::cms::KeyTransRecipientInfoGenerator
use bouncycastle::operator::AsymmetricKeyWrapper
use bouncycastle::operator::jcajce::JceAsymmetricKeyWrapper
use std::security

class JceKeyTransRecipientInfoGenerator {

    public func setProvider(providerName: String): JceKeyTransRecipientInfoGenerator {
    ((JceAsymmetricKeyWrapper)this.wrapper).setProvider(providerName)
    return this
    }

    public func setAlgorithmMapping(algorithm: ASN1ObjectIdentifier, algorithmName: String): JceKeyTransRecipientInfoGenerator {
    ((JceAsymmetricKeyWrapper)this.wrapper).setAlgorithmMapping(algorithm, algorithmName)
    return this
    }

}