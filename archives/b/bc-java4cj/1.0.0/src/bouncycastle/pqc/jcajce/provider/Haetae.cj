// Haetae.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.Haetae
// 模块: bouncycastle::pqc::jcajce::provider

use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::pqc::jcajce::provider::haetae::HaetaeKeyFactorySpi

class Haetae {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.Haetae", PREFIX + "HaetaeKeyFactorySpi")
    addKeyFactoryAlgorithm(provider, "HAETAE-2", PREFIX + "HaetaeKeyFactorySpi$HAETAE2", BCObjectIdentifiers.haetae2, new HaetaeKeyFactorySpi.HAETAE2())
    addKeyFactoryAlgorithm(provider, "HAETAE-3", PREFIX + "HaetaeKeyFactorySpi$HAETAE3", BCObjectIdentifiers.haetae3, new HaetaeKeyFactorySpi.HAETAE3())
    addKeyFactoryAlgorithm(provider, "HAETAE-5", PREFIX + "HaetaeKeyFactorySpi$HAETAE5", BCObjectIdentifiers.haetae5, new HaetaeKeyFactorySpi.HAETAE5())
    provider.addAlgorithm("KeyPairGenerator.Haetae", PREFIX + "HaetaeKeyPairGeneratorSpi")
    addKeyPairGeneratorAlgorithm(provider, "HAETAE-2", PREFIX + "HaetaeKeyPairGeneratorSpi$HAETAE2", BCObjectIdentifiers.haetae2)
    addKeyPairGeneratorAlgorithm(provider, "HAETAE-3", PREFIX + "HaetaeKeyPairGeneratorSpi$HAETAE3", BCObjectIdentifiers.haetae3)
    addKeyPairGeneratorAlgorithm(provider, "HAETAE-5", PREFIX + "HaetaeKeyPairGeneratorSpi$HAETAE5", BCObjectIdentifiers.haetae5)
    addSignatureAlgorithm(provider, "Haetae", PREFIX + "SignatureSpi$Base", BCObjectIdentifiers.haetae)
    addSignatureAlgorithm(provider, "HAETAE-2", PREFIX + "SignatureSpi$HAETAE2", BCObjectIdentifiers.haetae2)
    addSignatureAlgorithm(provider, "HAETAE-3", PREFIX + "SignatureSpi$HAETAE3", BCObjectIdentifiers.haetae3)
    addSignatureAlgorithm(provider, "HAETAE-5", PREFIX + "SignatureSpi$HAETAE5", BCObjectIdentifiers.haetae5)
    }

}