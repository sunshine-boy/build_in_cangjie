// MLKEM.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.MLKEM
// 模块: bouncycastle::jcajce::provider::asymmetric

use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::mlkem::MLKEMKeyFactorySpi
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use bouncycastle::jcajce::util::SpiUtil

class MLKEM {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.ML-KEM", PREFIX + "MLKEMKeyFactorySpi")
    provider.addAlgorithm("Alg.Alias.KeyFactory.MLKEM", "ML-KEM")
    addKeyFactoryAlgorithm(provider, "ML-KEM-512", PREFIX + "MLKEMKeyFactorySpi$MLKEM512", NISTObjectIdentifiers.id_alg_ml_kem_512, new MLKEMKeyFactorySpi.MLKEM512())
    addKeyFactoryAlgorithm(provider, "ML-KEM-768", PREFIX + "MLKEMKeyFactorySpi$MLKEM768", NISTObjectIdentifiers.id_alg_ml_kem_768, new MLKEMKeyFactorySpi.MLKEM768())
    addKeyFactoryAlgorithm(provider, "ML-KEM-1024", PREFIX + "MLKEMKeyFactorySpi$MLKEM1024", NISTObjectIdentifiers.id_alg_ml_kem_1024, new MLKEMKeyFactorySpi.MLKEM1024())
    provider.addAlgorithm("KeyPairGenerator.ML-KEM", PREFIX + "MLKEMKeyPairGeneratorSpi")
    provider.addAlgorithm("Alg.Alias.KeyPairGenerator.MLKEM", "ML-KEM")
    addKeyPairGeneratorAlgorithm(provider, "ML-KEM-512", PREFIX + "MLKEMKeyPairGeneratorSpi$MLKEM512", NISTObjectIdentifiers.id_alg_ml_kem_512)
    addKeyPairGeneratorAlgorithm(provider, "ML-KEM-768", PREFIX + "MLKEMKeyPairGeneratorSpi$MLKEM768", NISTObjectIdentifiers.id_alg_ml_kem_768)
    addKeyPairGeneratorAlgorithm(provider, "ML-KEM-1024", PREFIX + "MLKEMKeyPairGeneratorSpi$MLKEM1024", NISTObjectIdentifiers.id_alg_ml_kem_1024)
    provider.addAlgorithm("KeyGenerator.ML-KEM", PREFIX + "MLKEMKeyGeneratorSpi")
    addKeyGeneratorAlgorithm(provider, "ML-KEM-512", PREFIX + "MLKEMKeyGeneratorSpi$MLKEM512", NISTObjectIdentifiers.id_alg_ml_kem_512)
    addKeyGeneratorAlgorithm(provider, "ML-KEM-768", PREFIX + "MLKEMKeyGeneratorSpi$MLKEM768", NISTObjectIdentifiers.id_alg_ml_kem_768)
    addKeyGeneratorAlgorithm(provider, "ML-KEM-1024", PREFIX + "MLKEMKeyGeneratorSpi$MLKEM1024", NISTObjectIdentifiers.id_alg_ml_kem_1024)
    let keyFact: AsymmetricKeyInfoConverter = MLKEMKeyFactorySpi()
    provider.addAlgorithm("Cipher.ML-KEM", PREFIX + "MLKEMCipherSpi$Base")
    provider.addAlgorithm("Alg.Alias.Cipher.MLKEM", "ML-KEM")
    addCipherAlgorithm(provider, "ML-KEM-512", PREFIX + "MLKEMCipherSpi$MLKEM512", NISTObjectIdentifiers.id_alg_ml_kem_512)
    addCipherAlgorithm(provider, "ML-KEM-768", PREFIX + "MLKEMCipherSpi$MLKEM768", NISTObjectIdentifiers.id_alg_ml_kem_768)
    addCipherAlgorithm(provider, "ML-KEM-1024", PREFIX + "MLKEMCipherSpi$MLKEM1024", NISTObjectIdentifiers.id_alg_ml_kem_1024)
    provider.addKeyInfoConverter(NISTObjectIdentifiers.id_alg_ml_kem_512, keyFact)
    provider.addKeyInfoConverter(NISTObjectIdentifiers.id_alg_ml_kem_768, keyFact)
    provider.addKeyInfoConverter(NISTObjectIdentifiers.id_alg_ml_kem_1024, keyFact)
    if (SpiUtil.hasKEM())            {
                // "This algorithm supports keys with ML-KEM-512, ML-KEM-768, and ML-KEM-1024 parameter sets."
                provider.addAlgorithm("KEM.ML-KEM", PREFIX + "MLKEMSpi$MLKEM");

                addKEMAlgorithm(provider, "ML-KEM-512", PREFIX + "MLKEMSpi$MLKEM512", NISTObjectIdentifiers.id_alg_ml_kem_512);
                addKEMAlgorithm(provider, "ML-KEM-768", PREFIX + "MLKEMSpi$MLKEM768", NISTObjectIdentifiers.id_alg_ml_kem_768);
                addKEMAlgorithm(provider, "ML-KEM-1024", PREFIX + "MLKEMSpi$MLKEM1024", NISTObjectIdentifiers.id_alg_ml_kem_1024) {
    }
    }

}