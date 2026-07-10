// GOST.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.GOST
// 模块: bouncycastle::jcajce::provider::asymmetric

use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::gost::KeyFactorySpi
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider

class GOST {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyPairGenerator.GOST3410", PREFIX + "KeyPairGeneratorSpi")
    provider.addAlgorithm("Alg.Alias.KeyPairGenerator.GOST-3410", "GOST3410")
    provider.addAlgorithm("Alg.Alias.KeyPairGenerator.GOST-3410-94", "GOST3410")
    provider.addAlgorithm("KeyFactory.GOST3410", PREFIX + "KeyFactorySpi")
    provider.addAlgorithm("Alg.Alias.KeyFactory.GOST-3410", "GOST3410")
    provider.addAlgorithm("Alg.Alias.KeyFactory.GOST-3410-94", "GOST3410")
    provider.addAlgorithm("AlgorithmParameters.GOST3410", PREFIX + "AlgorithmParametersSpi")
    provider.addAlgorithm("AlgorithmParameterGenerator.GOST3410", PREFIX + "AlgorithmParameterGeneratorSpi")
    registerOid(provider, CryptoProObjectIdentifiers.gostR3410_94, "GOST3410", new KeyFactorySpi())
    registerOidAlgorithmParameterGenerator(provider, CryptoProObjectIdentifiers.gostR3410_94, "GOST3410")
    provider.addAlgorithm("Signature.GOST3410", PREFIX + "SignatureSpi")
    provider.addAlgorithm("Alg.Alias.Signature.GOST-3410", "GOST3410")
    provider.addAlgorithm("Alg.Alias.Signature.GOST-3410-94", "GOST3410")
    provider.addAlgorithm("Alg.Alias.Signature.GOST3411withGOST3410", "GOST3410")
    provider.addAlgorithm("Alg.Alias.Signature.GOST3411WITHGOST3410", "GOST3410")
    provider.addAlgorithm("Alg.Alias.Signature.GOST3411WithGOST3410", "GOST3410")
    provider.addAlgorithm("Alg.Alias.Signature.GOST3411/GOST3410", "GOST3410")
    provider.addAlgorithm("Alg.Alias.Signature." + CryptoProObjectIdentifiers.gostR3411_94_with_gostR3410_94, "GOST3410")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameterGenerator.GOST-3410", "GOST3410")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.GOST-3410", "GOST3410")
    }

}