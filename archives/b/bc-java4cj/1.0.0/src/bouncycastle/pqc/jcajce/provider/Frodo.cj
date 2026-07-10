// Frodo.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.Frodo
// 模块: bouncycastle::pqc::jcajce::provider

use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use bouncycastle::pqc::jcajce::provider::frodo::FrodoKeyFactorySpi

class Frodo {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.FRODO", PREFIX + "FrodoKeyFactorySpi")
    provider.addAlgorithm("KeyPairGenerator.FRODO", PREFIX + "FrodoKeyPairGeneratorSpi")
    provider.addAlgorithm("KeyGenerator.FRODO", PREFIX + "FrodoKeyGeneratorSpi")
    let keyFact: AsymmetricKeyInfoConverter = FrodoKeyFactorySpi()
    provider.addAlgorithm("Cipher.FRODO", PREFIX + "FrodoCipherSpi$Base")
    provider.addAlgorithm("Alg.Alias.Cipher." + BCObjectIdentifiers.pqc_kem_frodo, "FRODO")
    registerOid(provider, BCObjectIdentifiers.pqc_kem_frodo, "Frodo", keyFact)
    }

}