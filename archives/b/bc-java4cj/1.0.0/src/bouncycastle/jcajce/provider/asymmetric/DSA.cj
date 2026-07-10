// DSA.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.DSA
// 模块: bouncycastle::jcajce::provider::asymmetric

use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::dsa::DSAUtil
use bouncycastle::jcajce::provider::asymmetric::dsa::KeyFactorySpi
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter

class DSA {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("AlgorithmParameters.DSA", PREFIX + "AlgorithmParametersSpi")
    provider.addAlgorithm("AlgorithmParameterGenerator.DSA", PREFIX + "AlgorithmParameterGeneratorSpi")
    provider.addAlgorithm("KeyPairGenerator.DSA", PREFIX + "KeyPairGeneratorSpi")
    provider.addAlgorithm("KeyFactory.DSA", PREFIX + "KeyFactorySpi")
    provider.addAlgorithm("Signature.DSA", PREFIX + "DSASigner$stdDSA")
    provider.addAlgorithm("Signature.NONEWITHDSA", PREFIX + "DSASigner$noneDSA")
    provider.addAlgorithm("Alg.Alias.Signature.RAWDSA", "NONEWITHDSA")
    provider.addAlgorithm("Signature.DETDSA", PREFIX + "DSASigner$detDSA")
    provider.addAlgorithm("Signature.SHA1WITHDETDSA", PREFIX + "DSASigner$detDSA")
    provider.addAlgorithm("Signature.SHA224WITHDETDSA", PREFIX + "DSASigner$detDSA224")
    provider.addAlgorithm("Signature.SHA256WITHDETDSA", PREFIX + "DSASigner$detDSA256")
    provider.addAlgorithm("Signature.SHA384WITHDETDSA", PREFIX + "DSASigner$detDSA384")
    provider.addAlgorithm("Signature.SHA512WITHDETDSA", PREFIX + "DSASigner$detDSA512")
    provider.addAlgorithm("Signature.DDSA", PREFIX + "DSASigner$detDSA")
    provider.addAlgorithm("Signature.SHA1WITHDDSA", PREFIX + "DSASigner$detDSA")
    provider.addAlgorithm("Signature.SHA224WITHDDSA", PREFIX + "DSASigner$detDSA224")
    provider.addAlgorithm("Signature.SHA256WITHDDSA", PREFIX + "DSASigner$detDSA256")
    provider.addAlgorithm("Signature.SHA384WITHDDSA", PREFIX + "DSASigner$detDSA384")
    provider.addAlgorithm("Signature.SHA512WITHDDSA", PREFIX + "DSASigner$detDSA512")
    provider.addAlgorithm("Signature.SHA3-224WITHDDSA", PREFIX + "DSASigner$detDSASha3_224")
    provider.addAlgorithm("Signature.SHA3-256WITHDDSA", PREFIX + "DSASigner$detDSASha3_256")
    provider.addAlgorithm("Signature.SHA3-384WITHDDSA", PREFIX + "DSASigner$detDSASha3_384")
    provider.addAlgorithm("Signature.SHA3-512WITHDDSA", PREFIX + "DSASigner$detDSASha3_512")
    addSignatureAlgorithm(provider, "SHA224", "DSA", PREFIX + "DSASigner$dsa224", NISTObjectIdentifiers.dsa_with_sha224)
    addSignatureAlgorithm(provider, "SHA256", "DSA", PREFIX + "DSASigner$dsa256", NISTObjectIdentifiers.dsa_with_sha256)
    addSignatureAlgorithm(provider, "SHA384", "DSA", PREFIX + "DSASigner$dsa384", NISTObjectIdentifiers.dsa_with_sha384)
    addSignatureAlgorithm(provider, "SHA512", "DSA", PREFIX + "DSASigner$dsa512", NISTObjectIdentifiers.dsa_with_sha512)
    addSignatureAlgorithm(provider, "SHA3-224", "DSA", PREFIX + "DSASigner$dsaSha3_224", NISTObjectIdentifiers.id_dsa_with_sha3_224)
    addSignatureAlgorithm(provider, "SHA3-256", "DSA", PREFIX + "DSASigner$dsaSha3_256", NISTObjectIdentifiers.id_dsa_with_sha3_256)
    addSignatureAlgorithm(provider, "SHA3-384", "DSA", PREFIX + "DSASigner$dsaSha3_384", NISTObjectIdentifiers.id_dsa_with_sha3_384)
    addSignatureAlgorithm(provider, "SHA3-512", "DSA", PREFIX + "DSASigner$dsaSha3_512", NISTObjectIdentifiers.id_dsa_with_sha3_512)
    provider.addAlgorithm("Alg.Alias.Signature.SHA/DSA", "DSA")
    provider.addAlgorithm("Alg.Alias.Signature.SHA1withDSA", "DSA")
    provider.addAlgorithm("Alg.Alias.Signature.SHA1WITHDSA", "DSA")
    provider.addAlgorithm("Alg.Alias.Signature.1.3.14.3.2.26with1.2.840.10040.4.1", "DSA")
    provider.addAlgorithm("Alg.Alias.Signature.1.3.14.3.2.26with1.2.840.10040.4.3", "DSA")
    provider.addAlgorithm("Alg.Alias.Signature.DSAwithSHA1", "DSA")
    provider.addAlgorithm("Alg.Alias.Signature.DSAWITHSHA1", "DSA")
    provider.addAlgorithm("Alg.Alias.Signature.SHA1WithDSA", "DSA")
    provider.addAlgorithm("Alg.Alias.Signature.DSAWithSHA1", "DSA")
    addSignatureAlgorithm(provider, "RIPEMD160", "DSA", PREFIX + "DSASigner$dsaRMD160")
    let keyFact: AsymmetricKeyInfoConverter = KeyFactorySpi()
    var i = 0
    while (i != DSAUtil.dsaOids.size) {
        provider.addAlgorithm("Alg.Alias.Signature." + DSAUtil.dsaOids[i], "DSA")
        registerOid(provider, DSAUtil.dsaOids[i], "DSA", keyFact)
        registerOidAlgorithmParameterGenerator(provider, DSAUtil.dsaOids[i], "DSA")
        i++
    }
    }

}