// SPHINCS.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.SPHINCS
// 模块: bouncycastle::pqc::jcajce::provider

use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use bouncycastle::pqc::asn1::PQCObjectIdentifiers
use bouncycastle::pqc::jcajce::provider::sphincs::Sphincs256KeyFactorySpi

class SPHINCS {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.SPHINCS256", PREFIX + "Sphincs256KeyFactorySpi")
    provider.addAlgorithm("KeyPairGenerator.SPHINCS256", PREFIX + "Sphincs256KeyPairGeneratorSpi")
    addSignatureAlgorithm(provider, "SHA512", "SPHINCS256", PREFIX + "SignatureSpi$withSha512", PQCObjectIdentifiers.sphincs256_with_SHA512)
    addSignatureAlgorithm(provider, "SHA3-512", "SPHINCS256", PREFIX + "SignatureSpi$withSha3_512", PQCObjectIdentifiers.sphincs256_with_SHA3_512)
    let keyFact: AsymmetricKeyInfoConverter = Sphincs256KeyFactorySpi()
    registerOid(provider, PQCObjectIdentifiers.sphincs256, "SPHINCS256", keyFact)
    registerOidAlgorithmParameters(provider, PQCObjectIdentifiers.sphincs256, "SPHINCS256")
    }

}