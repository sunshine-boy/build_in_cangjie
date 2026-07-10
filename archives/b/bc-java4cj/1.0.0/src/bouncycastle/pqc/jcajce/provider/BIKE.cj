// BIKE.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.BIKE
// 模块: bouncycastle::pqc::jcajce::provider

use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use bouncycastle::pqc::jcajce::provider::bike::BIKEKeyFactorySpi

class BIKE {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.BIKE", PREFIX + "BIKEKeyFactorySpi")
    provider.addAlgorithm("KeyPairGenerator.BIKE", PREFIX + "BIKEKeyPairGeneratorSpi")
    provider.addAlgorithm("KeyGenerator.BIKE", PREFIX + "BIKEKeyGeneratorSpi")
    let keyFact: AsymmetricKeyInfoConverter = BIKEKeyFactorySpi()
    provider.addAlgorithm("Cipher.BIKE", PREFIX + "BIKECipherSpi$Base")
    provider.addAlgorithm("Alg.Alias.Cipher." + BCObjectIdentifiers.pqc_kem_bike, "BIKE")
    addCipherAlgorithm(provider, "BIKE128", PREFIX + "BIKECipherSpi$BIKE128", BCObjectIdentifiers.bike128)
    addCipherAlgorithm(provider, "BIKE192", PREFIX + "BIKECipherSpi$BIKE192", BCObjectIdentifiers.bike192)
    addCipherAlgorithm(provider, "BIKE256", PREFIX + "BIKECipherSpi$BIKE256", BCObjectIdentifiers.bike256)
    registerOid(provider, BCObjectIdentifiers.pqc_kem_bike, "BIKE", keyFact)
    }

}