// Hawk.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.Hawk
// 模块: bouncycastle::pqc::jcajce::provider

use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::pqc::jcajce::provider::hawk::HawkKeyFactorySpi

class Hawk {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.Hawk", PREFIX + "HawkKeyFactorySpi")
    addKeyFactoryAlgorithm(provider, "HAWK-256", PREFIX + "HawkKeyFactorySpi$HAWK_256", BCObjectIdentifiers.hawk256, new HawkKeyFactorySpi.HAWK_256())
    addKeyFactoryAlgorithm(provider, "HAWK-512", PREFIX + "HawkKeyFactorySpi$HAWK_512", BCObjectIdentifiers.hawk512, new HawkKeyFactorySpi.HAWK_512())
    addKeyFactoryAlgorithm(provider, "HAWK-1024", PREFIX + "HawkKeyFactorySpi$HAWK_1024", BCObjectIdentifiers.hawk1024, new HawkKeyFactorySpi.HAWK_1024())
    provider.addAlgorithm("KeyPairGenerator.Hawk", PREFIX + "HawkKeyPairGeneratorSpi")
    addKeyPairGeneratorAlgorithm(provider, "HAWK-256", PREFIX + "HawkKeyPairGeneratorSpi$HAWK_256", BCObjectIdentifiers.hawk256)
    addKeyPairGeneratorAlgorithm(provider, "HAWK-512", PREFIX + "HawkKeyPairGeneratorSpi$HAWK_512", BCObjectIdentifiers.hawk512)
    addKeyPairGeneratorAlgorithm(provider, "HAWK-1024", PREFIX + "HawkKeyPairGeneratorSpi$HAWK_1024", BCObjectIdentifiers.hawk1024)
    addSignatureAlgorithm(provider, "Hawk", PREFIX + "SignatureSpi$Base", BCObjectIdentifiers.hawk)
    addSignatureAlgorithm(provider, "HAWK-256", PREFIX + "SignatureSpi$HAWK_256", BCObjectIdentifiers.hawk256)
    addSignatureAlgorithm(provider, "HAWK-512", PREFIX + "SignatureSpi$HAWK_512", BCObjectIdentifiers.hawk512)
    addSignatureAlgorithm(provider, "HAWK-1024", PREFIX + "SignatureSpi$HAWK_1024", BCObjectIdentifiers.hawk1024)
    }

}