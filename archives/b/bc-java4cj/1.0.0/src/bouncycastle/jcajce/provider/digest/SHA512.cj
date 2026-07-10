// SHA512.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.SHA512
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SHA512tDigest
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::macs::OldHMac
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BaseSecretKeyFactory

class SHA512 {

    public func clone(): Any {
    let d: Digest = (super.clone() as Digest)
    d.digest = new SHA512Digest((SHA512Digest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.SHA-512", PREFIX + "$Digest")
    provider.addAlgorithm("Alg.Alias.MessageDigest.SHA512", "SHA-512")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + NISTObjectIdentifiers.id_sha512, "SHA-512")
    provider.addAlgorithm("MessageDigest.SHA-512/224", PREFIX + "$DigestT224")
    provider.addAlgorithm("Alg.Alias.MessageDigest.SHA512/224", "SHA-512/224")
    provider.addAlgorithm("Alg.Alias.MessageDigest.SHA512224", "SHA-512/224")
    provider.addAlgorithm("Alg.Alias.MessageDigest.SHA-512(224)", "SHA-512/224")
    provider.addAlgorithm("Alg.Alias.MessageDigest.SHA512(224)", "SHA-512/224")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + NISTObjectIdentifiers.id_sha512_224, "SHA-512/224")
    provider.addAlgorithm("MessageDigest.SHA-512/256", PREFIX + "$DigestT256")
    provider.addAlgorithm("Alg.Alias.MessageDigest.SHA512/256", "SHA-512/256")
    provider.addAlgorithm("Alg.Alias.MessageDigest.SHA512256", "SHA-512/256")
    provider.addAlgorithm("Alg.Alias.MessageDigest.SHA-512(256)", "SHA-512/256")
    provider.addAlgorithm("Alg.Alias.MessageDigest.SHA512(256)", "SHA-512/256")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + NISTObjectIdentifiers.id_sha512_256, "SHA-512/256")
    provider.addAlgorithm("Mac.OLDHMACSHA512", PREFIX + "$OldSHA512")
    provider.addAlgorithm("Mac.PBEWITHHMACSHA512", PREFIX + "$HashMac")
    addHMACAlgorithm(provider, "SHA512", PREFIX + "$HashMac",  PREFIX + "$KeyGenerator")
    addHMACAlias(provider, "SHA512", PKCSObjectIdentifiers.id_hmacWithSHA512)
    addHMACAlgorithm(provider, "SHA512/224", PREFIX + "$HashMacT224",  PREFIX + "$KeyGeneratorT224")
    addHMACAlgorithm(provider, "SHA512/256", PREFIX + "$HashMacT256",  PREFIX + "$KeyGeneratorT256")
    provider.addAlgorithm("SecretKeyFactory.HMACSHA512", PREFIX + "$KeyFactory")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + PKCSObjectIdentifiers.id_hmacWithSHA512, "HMACSHA512")
    provider.addAlgorithm("SecretKeyFactory.HMACSHA512/224", PREFIX + "$KeyFactory224")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.HMACSHA512(224)", "HMACSHA512/224")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + PKCSObjectIdentifiers.id_hmacWithSHA512_224, "HMACSHA512/224")
    provider.addAlgorithm("SecretKeyFactory.HMACSHA512/256", PREFIX + "$KeyFactory256")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.HMACSHA512(256)", "HMACSHA512/256")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + PKCSObjectIdentifiers.id_hmacWithSHA512_256, "HMACSHA512/256")
    }

}