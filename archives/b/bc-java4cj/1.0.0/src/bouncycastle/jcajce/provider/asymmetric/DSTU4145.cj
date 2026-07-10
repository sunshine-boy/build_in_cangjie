// DSTU4145.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.DSTU4145
// 模块: bouncycastle::jcajce::provider::asymmetric

use bouncycastle::asn1::ua::UAObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::dstu::KeyFactorySpi
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider

class DSTU4145 {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.DSTU4145", PREFIX + "KeyFactorySpi")
    provider.addAlgorithm("Alg.Alias.KeyFactory.DSTU-4145-2002", "DSTU4145")
    provider.addAlgorithm("Alg.Alias.KeyFactory.DSTU4145-3410", "DSTU4145")
    registerOid(provider, UAObjectIdentifiers.dstu4145le, "DSTU4145", new KeyFactorySpi())
    registerOidAlgorithmParameters(provider, UAObjectIdentifiers.dstu4145le, "DSTU4145")
    registerOid(provider, UAObjectIdentifiers.dstu4145be, "DSTU4145", new KeyFactorySpi())
    registerOidAlgorithmParameters(provider, UAObjectIdentifiers.dstu4145be, "DSTU4145")
    provider.addAlgorithm("KeyPairGenerator.DSTU4145", PREFIX + "KeyPairGeneratorSpi")
    provider.addAlgorithm("Alg.Alias.KeyPairGenerator.DSTU-4145", "DSTU4145")
    provider.addAlgorithm("Alg.Alias.KeyPairGenerator.DSTU-4145-2002", "DSTU4145")
    provider.addAlgorithm("Signature.DSTU4145", PREFIX + "SignatureSpi")
    provider.addAlgorithm("Alg.Alias.Signature.DSTU-4145", "DSTU4145")
    provider.addAlgorithm("Alg.Alias.Signature.DSTU-4145-2002", "DSTU4145")
    addSignatureAlgorithm(provider, "GOST3411", "DSTU4145LE", PREFIX + "SignatureSpiLe", UAObjectIdentifiers.dstu4145le)
    addSignatureAlgorithm(provider, "GOST3411", "DSTU4145", PREFIX + "SignatureSpi", UAObjectIdentifiers.dstu4145be)
    }

}