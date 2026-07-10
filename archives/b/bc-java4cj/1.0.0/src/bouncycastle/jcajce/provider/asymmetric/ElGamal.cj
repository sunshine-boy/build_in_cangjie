// ElGamal.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ElGamal
// 模块: bouncycastle::jcajce::provider::asymmetric

use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::elgamal::KeyFactorySpi
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter

class ElGamal {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("AlgorithmParameterGenerator.ELGAMAL", PREFIX + "AlgorithmParameterGeneratorSpi")
    provider.addAlgorithm("AlgorithmParameterGenerator.ElGamal", PREFIX + "AlgorithmParameterGeneratorSpi")
    provider.addAlgorithm("AlgorithmParameters.ELGAMAL", PREFIX + "AlgorithmParametersSpi")
    provider.addAlgorithm("AlgorithmParameters.ElGamal", PREFIX + "AlgorithmParametersSpi")
    provider.addAlgorithm("Cipher.ELGAMAL", PREFIX + "CipherSpi$NoPadding")
    provider.addAlgorithm("Cipher.ElGamal", PREFIX + "CipherSpi$NoPadding")
    provider.addAlgorithm("Alg.Alias.Cipher.ELGAMAL/ECB/PKCS1PADDING", "ELGAMAL/PKCS1")
    provider.addAlgorithm("Alg.Alias.Cipher.ELGAMAL/NONE/PKCS1PADDING", "ELGAMAL/PKCS1")
    provider.addAlgorithm("Alg.Alias.Cipher.ELGAMAL/NONE/NOPADDING", "ELGAMAL")
    provider.addAlgorithm("Cipher.ELGAMAL/PKCS1", PREFIX + "CipherSpi$PKCS1v1_5Padding")
    provider.addAlgorithm("KeyFactory.ELGAMAL", PREFIX + "KeyFactorySpi")
    provider.addAlgorithm("KeyFactory.ElGamal", PREFIX + "KeyFactorySpi")
    provider.addAlgorithm("KeyPairGenerator.ELGAMAL", PREFIX + "KeyPairGeneratorSpi")
    provider.addAlgorithm("KeyPairGenerator.ElGamal", PREFIX + "KeyPairGeneratorSpi")
    let keyFact: AsymmetricKeyInfoConverter = KeyFactorySpi()
    registerOid(provider, OIWObjectIdentifiers.elGamalAlgorithm, "ELGAMAL", keyFact)
    registerOidAlgorithmParameterGenerator(provider, OIWObjectIdentifiers.elGamalAlgorithm, "ELGAMAL")
    }

}