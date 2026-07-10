// NTRUPrime.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.NTRUPrime
// 模块: bouncycastle::pqc::jcajce::provider

use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use bouncycastle::jcajce::util::SpiUtil
use bouncycastle::pqc::jcajce::provider::ntruprime::NTRULPRimeKeyFactorySpi
use bouncycastle::pqc::jcajce::provider::ntruprime::SNTRUPrimeKeyFactorySpi

class NTRUPrime {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.NTRULPRIME", PREFIX + "NTRULPRimeKeyFactorySpi")
    provider.addAlgorithm("KeyPairGenerator.NTRULPRIME", PREFIX + "NTRULPRimeKeyPairGeneratorSpi")
    provider.addAlgorithm("KeyGenerator.NTRULPRIME", PREFIX + "NTRULPRimeKeyGeneratorSpi")
    let keyFact: AsymmetricKeyInfoConverter = NTRULPRimeKeyFactorySpi()
    addCipherAlgorithm(provider, "NTRULPRIME", PREFIX + "NTRULPRimeCipherSpi$Base", BCObjectIdentifiers.pqc_kem_ntrulprime)
    registerOid(provider, BCObjectIdentifiers.ntrulpr653, "NTRULPRIME", keyFact)
    registerOid(provider, BCObjectIdentifiers.ntrulpr761, "NTRULPRIME", keyFact)
    registerOid(provider, BCObjectIdentifiers.ntrulpr857, "NTRULPRIME", keyFact)
    registerOid(provider, BCObjectIdentifiers.ntrulpr953, "NTRULPRIME", keyFact)
    registerOid(provider, BCObjectIdentifiers.ntrulpr1013, "NTRULPRIME", keyFact)
    registerOid(provider, BCObjectIdentifiers.ntrulpr1277, "NTRULPRIME", keyFact)
    provider.addAlgorithm("KeyFactory.SNTRUPRIME", PREFIX + "SNTRUPrimeKeyFactorySpi")
    provider.addAlgorithm("KeyPairGenerator.SNTRUPRIME", PREFIX + "SNTRUPrimeKeyPairGeneratorSpi")
    provider.addAlgorithm("KeyGenerator.SNTRUPRIME", PREFIX + "SNTRUPrimeKeyGeneratorSpi")
    keyFact = new SNTRUPrimeKeyFactorySpi()
    addCipherAlgorithm(provider, "SNTRUPRIME", PREFIX + "SNTRUPrimeCipherSpi$Base", BCObjectIdentifiers.pqc_kem_sntruprime)
    registerOid(provider, BCObjectIdentifiers.sntrup653, "SNTRUPRIME", keyFact)
    registerOid(provider, BCObjectIdentifiers.sntrup761, "SNTRUPRIME", keyFact)
    registerOid(provider, BCObjectIdentifiers.sntrup857, "SNTRUPRIME", keyFact)
    registerOid(provider, BCObjectIdentifiers.sntrup953, "SNTRUPRIME", keyFact)
    registerOid(provider, BCObjectIdentifiers.sntrup1013, "SNTRUPRIME", keyFact)
    registerOid(provider, BCObjectIdentifiers.sntrup1277, "SNTRUPRIME", keyFact)
    if (SpiUtil.hasKEM())            {
                // TODO Per-parameter-set SPI classes?
                addKEMAlgorithm(provider, "SNTRUPRIME", PREFIX + "SNTRUPrimeKEMSpi$SNTRUPrime", BCObjectIdentifiers.pqc_kem_sntruprime) {
    }
    }

}