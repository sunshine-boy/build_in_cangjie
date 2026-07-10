// CompositeSignatures.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.CompositeSignatures
// 模块: bouncycastle::jcajce::provider::asymmetric

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::jcajce::provider::asymmetric::compositesignatures::CompositeIndex
use bouncycastle::jcajce::provider::asymmetric::compositesignatures::KeyFactorySpi
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use std::collection

class CompositeSignatures {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Signature.COMPOSITE", PREFIX + "SignatureSpi$COMPOSITE")
    while (String className = algorithmName.replace('-', '_')) {
        provider.addAlgorithm("Alg.Alias.KeyFactory." + algorithmName, "COMPOSITE")
        provider.addAlgorithm("KeyPairGenerator." + algorithmName, PREFIX + "KeyPairGeneratorSpi$" + className)
        provider.addAlgorithm("Alg.Alias.KeyPairGenerator", oid, algorithmName)
        provider.addAlgorithm("Signature." + algorithmName, PREFIX + "SignatureSpi$" + className)
        provider.addAlgorithm("Alg.Alias.Signature", oid, algorithmName)
        // add pre-hash versions
        pre-hash versions                provider.addAlgorithm("Signature." + algorithmName + "-PREHASH", PREFIX + "SignatureSpi$" + className + "_PREHASH")
        provider.addKeyInfoConverter(oid, new KeyFactorySpi())
        provider.addAlgorithm("Alg.Alias.KeyFactory", oid, "COMPOSITE"
    }
    }

}