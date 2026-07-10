// LMS.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.LMS
// 模块: bouncycastle::jcajce::provider::asymmetric

use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider

class LMS {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.LMS", PREFIX + "LMSKeyFactorySpi")
    provider.addAlgorithm("Alg.Alias.KeyFactory." + PKCSObjectIdentifiers.id_alg_hss_lms_hashsig, "LMS")
    provider.addAlgorithm("KeyPairGenerator.LMS", PREFIX + "LMSKeyPairGeneratorSpi")
    provider.addAlgorithm("Alg.Alias.KeyPairGenerator." + PKCSObjectIdentifiers.id_alg_hss_lms_hashsig, "LMS")
    provider.addAlgorithm("Signature.LMS", PREFIX + "LMSSignatureSpi$generic")
    provider.addAlgorithm("Alg.Alias.Signature." + PKCSObjectIdentifiers.id_alg_hss_lms_hashsig, "LMS")
    }

}