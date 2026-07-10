// SHA3.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.SHA3
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::digests::ParallelHash
use bouncycastle::crypto::digests::SHA3Digest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::digests::TupleHash
use bouncycastle::crypto::macs::HMac
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BaseSecretKeyFactory

class SHA3 {

    public func clone(): Any {
    let d: BCMessageDigest = (super.clone() as BCMessageDigest)
    d.digest = new SHA3Digest((SHA3Digest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.SHA3-224", PREFIX + "$Digest224")
    provider.addAlgorithm("MessageDigest.SHA3-256", PREFIX + "$Digest256")
    provider.addAlgorithm("MessageDigest.SHA3-384", PREFIX + "$Digest384")
    provider.addAlgorithm("MessageDigest.SHA3-512", PREFIX + "$Digest512")
    provider.addAlgorithm("MessageDigest", NISTObjectIdentifiers.id_sha3_224, PREFIX + "$Digest224")
    provider.addAlgorithm("MessageDigest", NISTObjectIdentifiers.id_sha3_256, PREFIX + "$Digest256")
    provider.addAlgorithm("MessageDigest", NISTObjectIdentifiers.id_sha3_384, PREFIX + "$Digest384")
    provider.addAlgorithm("MessageDigest", NISTObjectIdentifiers.id_sha3_512, PREFIX + "$Digest512")
    provider.addAlgorithm("MessageDigest.SHAKE256-512", PREFIX + "$DigestShake256_512")
    provider.addAlgorithm("MessageDigest.SHAKE128-256", PREFIX + "$DigestShake128_256")
    provider.addAlgorithm("MessageDigest", NISTObjectIdentifiers.id_shake256, PREFIX + "$DigestShake256_512")
    provider.addAlgorithm("MessageDigest", NISTObjectIdentifiers.id_shake128, PREFIX + "$DigestShake128_256")
    provider.addAlgorithm("Alg.Alias.MessageDigest.SHAKE256", "SHAKE256-512")
    provider.addAlgorithm("Alg.Alias.MessageDigest.SHAKE128", "SHAKE128-256")
    addHMACAlgorithm(provider, "SHA3-224", PREFIX + "$HashMac224",  PREFIX + "$KeyGenerator224")
    addHMACAlias(provider, "SHA3-224", NISTObjectIdentifiers.id_hmacWithSHA3_224)
    provider.addAlgorithm("SecretKeyFactory.HMACSHA3-224", PREFIX + "$KeyFactory224")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + NISTObjectIdentifiers.id_hmacWithSHA3_224, "HMACSHA3-224")
    addHMACAlgorithm(provider, "SHA3-256", PREFIX + "$HashMac256",  PREFIX + "$KeyGenerator256")
    addHMACAlias(provider, "SHA3-256", NISTObjectIdentifiers.id_hmacWithSHA3_256)
    provider.addAlgorithm("SecretKeyFactory.HMACSHA3-256", PREFIX + "$KeyFactory256")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + NISTObjectIdentifiers.id_hmacWithSHA3_256, "HMACSHA3-256")
    addHMACAlgorithm(provider, "SHA3-384", PREFIX + "$HashMac384",  PREFIX + "$KeyGenerator384")
    addHMACAlias(provider, "SHA3-384", NISTObjectIdentifiers.id_hmacWithSHA3_384)
    provider.addAlgorithm("SecretKeyFactory.HMACSHA3-384", PREFIX + "$KeyFactory384")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + NISTObjectIdentifiers.id_hmacWithSHA3_384, "HMACSHA3-384")
    addHMACAlgorithm(provider, "SHA3-512", PREFIX + "$HashMac512",  PREFIX + "$KeyGenerator512")
    addHMACAlias(provider, "SHA3-512", NISTObjectIdentifiers.id_hmacWithSHA3_512)
    provider.addAlgorithm("SecretKeyFactory.HMACSHA3-512", PREFIX + "$KeyFactory512")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + NISTObjectIdentifiers.id_hmacWithSHA3_512, "HMACSHA3-512")
    let KMAC_SPI: String = KMacSpi.class.name
    addKMACAlgorithm(provider, "128", KMAC_SPI + "$KMac128",  PREFIX + "$KeyGenerator256")
    addKMACAlias(provider, "128", NISTObjectIdentifiers.id_KmacWithSHAKE128)
    addKMACAlias(provider, "128", NISTObjectIdentifiers.id_Kmac128)
    provider.addAlgorithm("SecretKeyFactory.KMAC128", PREFIX + "$KeyFactoryKMAC128")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + NISTObjectIdentifiers.id_Kmac128, "KMAC128")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + NISTObjectIdentifiers.id_KmacWithSHAKE128, "KMAC128")
    provider.addAlgorithm("AlgorithmParameters." + NISTObjectIdentifiers.id_KmacWithSHAKE128,                KMACAlgorithmParameters.class.name + "$KMac128")
    provider.addAlgorithm("AlgorithmParameters." + NISTObjectIdentifiers.id_Kmac128,                KMACAlgorithmParameters.class.name + "$KMac128")
    addKMACAlgorithm(provider, "256", KMAC_SPI + "$KMac256",  PREFIX + "$KeyGenerator512")
    addKMACAlias(provider, "256", NISTObjectIdentifiers.id_KmacWithSHAKE256)
    addKMACAlias(provider, "256", NISTObjectIdentifiers.id_Kmac256)
    provider.addAlgorithm("SecretKeyFactory.KMAC256", PREFIX + "$KeyFactoryKMAC256")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + NISTObjectIdentifiers.id_Kmac256, "KMAC256")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + NISTObjectIdentifiers.id_KmacWithSHAKE256, "KMAC256")
    provider.addAlgorithm("AlgorithmParameters." + NISTObjectIdentifiers.id_KmacWithSHAKE256,                KMACAlgorithmParameters.class.name + "$KMac256")
    provider.addAlgorithm("AlgorithmParameters." + NISTObjectIdentifiers.id_Kmac256,                KMACAlgorithmParameters.class.name + "$KMac256")
    provider.addAlgorithm("MessageDigest.TUPLEHASH256-512", PREFIX + "$DigestTupleHash256_512")
    provider.addAlgorithm("MessageDigest.TUPLEHASH128-256", PREFIX + "$DigestTupleHash128_256")
    provider.addAlgorithm("Alg.Alias.MessageDigest.TUPLEHASH256", "TUPLEHASH256-512")
    provider.addAlgorithm("Alg.Alias.MessageDigest.TUPLEHASH128", "TUPLEHASH128-256")
    provider.addAlgorithm("MessageDigest.PARALLELHASH256-512", PREFIX + "$DigestParallelHash256_512")
    provider.addAlgorithm("MessageDigest.PARALLELHASH128-256", PREFIX + "$DigestParallelHash128_256")
    provider.addAlgorithm("Alg.Alias.MessageDigest.PARALLELHASH256", "PARALLELHASH256-512")
    provider.addAlgorithm("Alg.Alias.MessageDigest.PARALLELHASH128", "PARALLELHASH128-256")
    }

}