// NTRUPlus.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.NTRUPlus
// 模块: bouncycastle::pqc::jcajce::provider

use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use bouncycastle::pqc::jcajce::provider::ntruplus::NTRUPlusKeyFactorySpi

class NTRUPlus {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.NTRUPLUS", PREFIX + "NTRUPlusKeyFactorySpi")
    provider.addAlgorithm("Alg.Alias.KeyFactory.NTRUPLUS", "NTRUPLUS")
    addKeyFactoryAlgorithm(provider, "NTRU+KEM-768", PREFIX + "NTRUPlusKeyFactorySpi$NTRUPlus768", BCObjectIdentifiers.ntruplus768, new NTRUPlusKeyFactorySpi.NTRUPlus768())
    addKeyFactoryAlgorithm(provider, "NTRU+KEM-864", PREFIX + "NTRUPlusKeyFactorySpi$NTRUPlus864", BCObjectIdentifiers.ntruplus864,  new NTRUPlusKeyFactorySpi.NTRUPlus864())
    addKeyFactoryAlgorithm(provider, "NTRU+KEM-1152", PREFIX + "NTRUPlusKeyFactorySpi$NTRUPlus1152", BCObjectIdentifiers.ntruplus1152,  new NTRUPlusKeyFactorySpi.NTRUPlus1152())
    provider.addAlgorithm("KeyPairGenerator.NTRUPLUS", PREFIX + "NTRUPlusKeyPairGeneratorSpi")
    provider.addAlgorithm("Alg.Alias.KeyPairGenerator.NTRUPLUS", "NTRUPLUS")
    addKeyPairGeneratorAlgorithm(provider, "NTRU+KEM-768", PREFIX + "NTRUPlusKeyPairGeneratorSpi$NTRUPlus768", BCObjectIdentifiers.ntruplus768)
    addKeyPairGeneratorAlgorithm(provider, "NTRU+KEM-864", PREFIX + "NTRUPlusKeyPairGeneratorSpi$NTRUPlus864", BCObjectIdentifiers.ntruplus864)
    addKeyPairGeneratorAlgorithm(provider, "NTRU+KEM-1152", PREFIX + "NTRUPlusKeyPairGeneratorSpi$NTRUPlus1152", BCObjectIdentifiers.ntruplus1152)
    provider.addAlgorithm("KeyGenerator.NTRUPLUS", PREFIX + "NTRUPlusKeyGeneratorSpi")
    addKeyGeneratorAlgorithm(provider, "NTRU+KEM-768", PREFIX + "NTRUPlusKeyGeneratorSpi$NTRUPlus768", BCObjectIdentifiers.ntruplus768)
    addKeyGeneratorAlgorithm(provider, "NTRU+KEM-864", PREFIX + "NTRUPlusKeyGeneratorSpi$NTRUPlus864", BCObjectIdentifiers.ntruplus864)
    addKeyGeneratorAlgorithm(provider, "NTRU+KEM-1152", PREFIX + "NTRUPlusKeyGeneratorSpi$NTRUPlus1152", BCObjectIdentifiers.ntruplus1152)
    let keyFact: AsymmetricKeyInfoConverter = NTRUPlusKeyFactorySpi()
    provider.addAlgorithm("Cipher.NTRUPLUS", PREFIX + "NTRUPlusCipherSpi$Base")
    provider.addAlgorithm("Alg.Alias.Cipher.NTRUPLUS", "NTRUPLUS")
    provider.addAlgorithm("Alg.Alias.Cipher." + BCObjectIdentifiers.pqc_kem_ntruplus, "NTRUPLUS")
    addCipherAlgorithm(provider, "NTRU+KEM-768", PREFIX + "NTRUPlusCipherSpi$NTRUPlus768", BCObjectIdentifiers.ntruplus768)
    addCipherAlgorithm(provider, "NTRU+KEM-864", PREFIX + "NTRUPlusCipherSpi$NTRUPlus864", BCObjectIdentifiers.ntruplus864)
    addCipherAlgorithm(provider, "NTRU+KEM-1152", PREFIX + "NTRUPlusCipherSpi$NTRUPlus1152", BCObjectIdentifiers.ntruplus1152)
    registerOid(provider, BCObjectIdentifiers.pqc_kem_ntruplus, "NTRUPLUS", keyFact)
    provider.addKeyInfoConverter(BCObjectIdentifiers.ntruplus768, keyFact)
    provider.addKeyInfoConverter(BCObjectIdentifiers.ntruplus864, keyFact)
    provider.addKeyInfoConverter(BCObjectIdentifiers.ntruplus1152, keyFact)
    }

}