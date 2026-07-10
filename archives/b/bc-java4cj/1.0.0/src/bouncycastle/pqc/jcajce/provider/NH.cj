// NH.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.NH
// 模块: bouncycastle::pqc::jcajce::provider

use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use bouncycastle::pqc::asn1::PQCObjectIdentifiers
use bouncycastle::pqc::jcajce::provider::newhope::NHKeyFactorySpi

class NH {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.NH", PREFIX + "NHKeyFactorySpi")
    provider.addAlgorithm("KeyPairGenerator.NH", PREFIX + "NHKeyPairGeneratorSpi")
    provider.addAlgorithm("KeyAgreement.NH", PREFIX + "KeyAgreementSpi")
    let keyFact: AsymmetricKeyInfoConverter = NHKeyFactorySpi()
    registerOid(provider, PQCObjectIdentifiers.newHope, "NH", keyFact)
    }

}