// ECGOST.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ECGOST
// 模块: bouncycastle::jcajce::provider::asymmetric

use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::internal::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::ecgost::KeyFactorySpi
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider

class ECGOST {

    public func configure(provider: ConfigurableProvider) {
    // ========= GOST34.10 2001
    OST34.10 2001            provider.addAlgorithm("KeyFactory.ECGOST3410", PREFIX + "KeyFactorySpi")
    provider.addAlgorithm("Alg.Alias.KeyFactory.GOST-3410-2001", "ECGOST3410")
    provider.addAlgorithm("Alg.Alias.KeyFactory.ECGOST-3410", "ECGOST3410")
    registerOid(provider, CryptoProObjectIdentifiers.gostR3410_2001,                    "ECGOST3410", new KeyFactorySpi())
    registerOid(provider, CryptoProObjectIdentifiers.gostR3410_2001DH,                    "ECGOST3410", new KeyFactorySpi())
    registerOidAlgorithmParameters(provider, CryptoProObjectIdentifiers.gostR3410_2001,                    "ECGOST3410")
    provider.addAlgorithm("KeyPairGenerator.ECGOST3410", PREFIX + "KeyPairGeneratorSpi")
    provider.addAlgorithm("Alg.Alias.KeyPairGenerator.ECGOST-3410", "ECGOST3410")
    provider.addAlgorithm("Alg.Alias.KeyPairGenerator.GOST-3410-2001", "ECGOST3410")
    provider.addAlgorithm("Signature.ECGOST3410", PREFIX + "SignatureSpi")
    provider.addAlgorithm("Alg.Alias.Signature.ECGOST-3410", "ECGOST3410")
    provider.addAlgorithm("Alg.Alias.Signature.GOST-3410-2001", "ECGOST3410")
    provider.addAlgorithm("KeyAgreement.ECGOST3410", PREFIX + "KeyAgreementSpi$ECVKO")
    provider.addAlgorithm("Alg.Alias.KeyAgreement." + CryptoProObjectIdentifiers.gostR3410_2001, "ECGOST3410")
    provider.addAlgorithm("Alg.Alias.KeyAgreement.GOST-3410-2001", "ECGOST3410")
    provider.addAlgorithm("Alg.Alias.KeyAgreement." + CryptoProObjectIdentifiers.gostR3410_2001_CryptoPro_ESDH, "ECGOST3410")
    // No AlgorithmParameters.ECGOST3410 registration in the jdk1.4 build: JRE 1.4's
    e jdk1.4 build: JRE 1.4's
            // sun.security.x509.AlgorithmId consults installed providers while parsing GOST
            // certificates, and the ec.AlgorithmParametersSpi that base registers (github #646)
            // cannot decode GostR3410 parameter sequences - an absent registration makes the
            // Sun parser fall back gracefully instead of failing the certificate parse.

            addSignatureAlgorithm(provider, "GOST3411",
                    "ECGOST3410", PREFIX + "SignatureSpi",
                    CryptoProObjectIdentifiers.gostR3411_94_with_gostR3410_2001)
    }

}