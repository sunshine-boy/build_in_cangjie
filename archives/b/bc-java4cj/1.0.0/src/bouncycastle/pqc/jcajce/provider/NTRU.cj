// NTRU.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.NTRU
// 模块: bouncycastle::pqc::jcajce::provider

use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use bouncycastle::jcajce::util::SpiUtil
use bouncycastle::pqc::jcajce::provider::ntru::NTRUKeyFactorySpi

class NTRU {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.NTRU", PREFIX + "NTRUKeyFactorySpi")
    provider.addAlgorithm("KeyPairGenerator.NTRU", PREFIX + "NTRUKeyPairGeneratorSpi")
    provider.addAlgorithm("KeyGenerator.NTRU", PREFIX + "NTRUKeyGeneratorSpi")
    provider.addAlgorithm("Alg.Alias.KeyGenerator." + BCObjectIdentifiers.pqc_kem_ntru, "NTRU")
    provider.addAlgorithm("Alg.Alias.KeyGenerator." + BCObjectIdentifiers.ntruhps2048509, "NTRU")
    provider.addAlgorithm("Alg.Alias.KeyGenerator." + BCObjectIdentifiers.ntruhps2048677, "NTRU")
    provider.addAlgorithm("Alg.Alias.KeyGenerator." + BCObjectIdentifiers.ntruhps4096821, "NTRU")
    provider.addAlgorithm("Alg.Alias.KeyGenerator." + BCObjectIdentifiers.ntruhps40961229, "NTRU")
    provider.addAlgorithm("Alg.Alias.KeyGenerator." + BCObjectIdentifiers.ntruhrss701, "NTRU")
    provider.addAlgorithm("Alg.Alias.KeyGenerator." + BCObjectIdentifiers.ntruhrss1373, "NTRU")
    let keyFact: AsymmetricKeyInfoConverter = NTRUKeyFactorySpi()
    addCipherAlgorithm(provider, "NTRU", PREFIX + "NTRUCipherSpi$Base", BCObjectIdentifiers.pqc_kem_ntru)
    provider.addAlgorithm("Alg.Alias.Cipher." + BCObjectIdentifiers.ntruhps2048509, "NTRU")
    provider.addAlgorithm("Alg.Alias.Cipher." + BCObjectIdentifiers.ntruhps2048677, "NTRU")
    provider.addAlgorithm("Alg.Alias.Cipher." + BCObjectIdentifiers.ntruhps4096821, "NTRU")
    provider.addAlgorithm("Alg.Alias.Cipher." + BCObjectIdentifiers.ntruhps40961229, "NTRU")
    provider.addAlgorithm("Alg.Alias.Cipher." + BCObjectIdentifiers.ntruhrss701, "NTRU")
    provider.addAlgorithm("Alg.Alias.Cipher." + BCObjectIdentifiers.ntruhrss1373, "NTRU")
    registerOid(provider, BCObjectIdentifiers.pqc_kem_ntru, "NTRU", keyFact)
    registerOid(provider, BCObjectIdentifiers.ntruhps2048509, "NTRU", keyFact)
    registerOid(provider, BCObjectIdentifiers.ntruhps2048677, "NTRU", keyFact)
    registerOid(provider, BCObjectIdentifiers.ntruhps4096821, "NTRU", keyFact)
    registerOid(provider, BCObjectIdentifiers.ntruhps40961229, "NTRU", keyFact)
    registerOid(provider, BCObjectIdentifiers.ntruhrss701, "NTRU", keyFact)
    registerOid(provider, BCObjectIdentifiers.ntruhrss1373, "NTRU", keyFact)
    if (SpiUtil.hasKEM())            {
                // TODO Per-parameter-set SPI classes?
                addKEMAlgorithm(provider, "NTRU", PREFIX + "NTRUKEMSpi$NTRU", BCObjectIdentifiers.pqc_kem_ntru) {
    }
    }

}