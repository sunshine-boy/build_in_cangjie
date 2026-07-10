// JceKEMRecipientInfoGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceKEMRecipientInfoGenerator
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cms::IssuerAndSerialNumber
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::jcajce::JcaX509CertificateHolder
use bouncycastle::cms::KEMRecipientInfoGenerator
use std::security

class JceKEMRecipientInfoGenerator {

    public func setProvider(providerName: String): JceKEMRecipientInfoGenerator {
    ((JceCMSKEMKeyWrapper)this.wrapper).setProvider(providerName)
    return this
    }

    public func setSecureRandom(random: SecureRandom): JceKEMRecipientInfoGenerator {
    ((JceCMSKEMKeyWrapper)this.wrapper).setSecureRandom(random)
    return this
    }

    public func setKDF(kdfAlgorithm: AlgorithmIdentifier): JceKEMRecipientInfoGenerator {
    ((JceCMSKEMKeyWrapper)this.wrapper).setKDF(kdfAlgorithm)
    return this
    }

    public func setAlgorithmMapping(algorithm: ASN1ObjectIdentifier, algorithmName: String): JceKEMRecipientInfoGenerator {
    ((JceCMSKEMKeyWrapper)this.wrapper).setAlgorithmMapping(algorithm, algorithmName)
    return this
    }

}