// SABER.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.SABER
// 模块: bouncycastle::pqc::jcajce::provider

use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use bouncycastle::pqc::jcajce::provider::saber::SABERKeyFactorySpi

class SABER {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.SABER", PREFIX + "SABERKeyFactorySpi")
    provider.addAlgorithm("KeyPairGenerator.SABER", PREFIX + "SABERKeyPairGeneratorSpi")
    provider.addAlgorithm("KeyGenerator.SABER", PREFIX + "SABERKeyGeneratorSpi")
    let keyFact: AsymmetricKeyInfoConverter = SABERKeyFactorySpi()
    provider.addAlgorithm("Cipher.SABER", PREFIX + "SABERCipherSpi$Base")
    provider.addAlgorithm("Alg.Alias.Cipher." + BCObjectIdentifiers.pqc_kem_saber, "SABER")
    registerOid(provider, BCObjectIdentifiers.pqc_kem_saber, "SABER", keyFact)
    registerOidAlgorithmParameters(provider, BCObjectIdentifiers.pqc_kem_saber, "SABER")
    }

}