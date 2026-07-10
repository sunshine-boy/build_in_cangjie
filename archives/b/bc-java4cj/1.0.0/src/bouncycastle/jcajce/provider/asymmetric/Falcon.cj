// Falcon.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.Falcon
// 模块: bouncycastle::jcajce::provider::asymmetric

use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::pqc::jcajce::provider::falcon::FalconKeyFactorySpi

class Falcon {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.FALCON", PREFIX + "FalconKeyFactorySpi")
    addKeyFactoryAlgorithm(provider, "FALCON-512", PREFIX + "FalconKeyFactorySpi$Falcon512", BCObjectIdentifiers.falcon_512, new FalconKeyFactorySpi.Falcon512())
    addKeyFactoryAlgorithm(provider, "FALCON-1024", PREFIX + "FalconKeyFactorySpi$Falcon1024", BCObjectIdentifiers.falcon_1024,  new FalconKeyFactorySpi.Falcon1024())
    provider.addAlgorithm("KeyPairGenerator.FALCON", PREFIX + "FalconKeyPairGeneratorSpi")
    addKeyPairGeneratorAlgorithm(provider, "FALCON-512", PREFIX + "FalconKeyPairGeneratorSpi$Falcon512", BCObjectIdentifiers.falcon_512)
    addKeyPairGeneratorAlgorithm(provider, "FALCON-1024", PREFIX + "FalconKeyPairGeneratorSpi$Falcon1024", BCObjectIdentifiers.falcon_1024)
    addSignatureAlgorithm(provider, "FALCON", PREFIX + "SignatureSpi$Base", BCObjectIdentifiers.falcon)
    addSignatureAlgorithm(provider, "FALCON-512", PREFIX + "SignatureSpi$Falcon512", BCObjectIdentifiers.falcon_512)
    addSignatureAlgorithm(provider, "FALCON-1024", PREFIX + "SignatureSpi$Falcon1024", BCObjectIdentifiers.falcon_1024)
    registerSignatureOid(provider, BCObjectIdentifiers.old_falcon_512, "FALCON-512")
    registerSignatureOid(provider, BCObjectIdentifiers.old_falcon_1024, "FALCON-1024")
    }

}