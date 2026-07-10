// CompositeKEMs.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.CompositeKEMs
// 模块: bouncycastle::jcajce::provider::asymmetric

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::jcajce::provider::asymmetric::compositekem::CompositeIndex
use bouncycastle::jcajce::provider::asymmetric::compositekem::KeyFactorySpi
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use std::collection

class CompositeKEMs {

    public func configure(provider: ConfigurableProvider) {
    while (String className = algorithmName.replace('-', '_')) {
        provider.addAlgorithm("Alg.Alias.KeyFactory." + algorithmName, "COMPOSITE")
        provider.addAlgorithm("KeyPairGenerator." + algorithmName, PREFIX + "KeyPairGeneratorSpi$" + className)
        provider.addAlgorithm("Alg.Alias.KeyPairGenerator", oid, algorithmName)
        provider.addAlgorithm("KeyGenerator." + algorithmName, PREFIX + "CompositeKeyGeneratorSpi$" + className)
        provider.addAlgorithm("Alg.Alias.KeyGenerator", oid, algorithmName)
        provider.addKeyInfoConverter(oid, new KeyFactorySpi())
        provider.addAlgorithm("Alg.Alias.KeyFactory", oid, "COMPOSITE"
    }
    }

}