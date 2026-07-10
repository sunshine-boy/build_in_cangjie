// SQIsign.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.SQIsign
// 模块: bouncycastle::pqc::jcajce::provider

use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::pqc::jcajce::provider::sqisign::SQIsignKeyFactorySpi

class SQIsign {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.SQIsign", PREFIX + "SQIsignKeyFactorySpi")
    addKeyFactoryAlgorithm(provider, "sqisign_lvl1", PREFIX + "SQIsignKeyFactorySpi$SQIsign_lvl1", BCObjectIdentifiers.sqisign_lvl1, new SQIsignKeyFactorySpi.SQIsign_lvl1())
    addKeyFactoryAlgorithm(provider, "sqisign_lvl3", PREFIX + "SQIsignKeyFactorySpi$SQIsign_lvl3", BCObjectIdentifiers.sqisign_lvl3, new SQIsignKeyFactorySpi.SQIsign_lvl3())
    addKeyFactoryAlgorithm(provider, "sqisign_lvl5", PREFIX + "SQIsignKeyFactorySpi$SQIsign_lvl5", BCObjectIdentifiers.sqisign_lvl5, new SQIsignKeyFactorySpi.SQIsign_lvl5())
    provider.addAlgorithm("KeyPairGenerator.SQIsign", PREFIX + "SQIsignKeyPairGeneratorSpi")
    addKeyPairGeneratorAlgorithm(provider, "sqisign_lvl1", PREFIX + "SQIsignKeyPairGeneratorSpi$SQIsign_lvl1", BCObjectIdentifiers.sqisign_lvl1)
    addKeyPairGeneratorAlgorithm(provider, "sqisign_lvl3", PREFIX + "SQIsignKeyPairGeneratorSpi$SQIsign_lvl3", BCObjectIdentifiers.sqisign_lvl3)
    addKeyPairGeneratorAlgorithm(provider, "sqisign_lvl5", PREFIX + "SQIsignKeyPairGeneratorSpi$SQIsign_lvl5", BCObjectIdentifiers.sqisign_lvl5)
    addSignatureAlgorithm(provider, "SQIsign", PREFIX + "SignatureSpi$Base", BCObjectIdentifiers.sqisign)
    addSignatureAlgorithm(provider, "sqisign_lvl1", PREFIX + "SignatureSpi$SQIsign_lvl1", BCObjectIdentifiers.sqisign_lvl1)
    addSignatureAlgorithm(provider, "sqisign_lvl3", PREFIX + "SignatureSpi$SQIsign_lvl3", BCObjectIdentifiers.sqisign_lvl3)
    addSignatureAlgorithm(provider, "sqisign_lvl5", PREFIX + "SignatureSpi$SQIsign_lvl5", BCObjectIdentifiers.sqisign_lvl5)
    }

}