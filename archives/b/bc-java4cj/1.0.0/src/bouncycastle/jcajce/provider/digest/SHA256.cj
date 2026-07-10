// SHA256.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.SHA256
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::macs::HMac
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BaseSecretKeyFactory
use bouncycastle::jcajce::provider::symmetric::util::PBESecretKeyFactory

class SHA256 {

    public func clone(): Any {
    let d: Digest = (super.clone() as Digest)
    d.digest = SHA256Digest.newInstance(digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.SHA-256", PREFIX + "$Digest")
    provider.addAlgorithm("Alg.Alias.MessageDigest.SHA256", "SHA-256")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + NISTObjectIdentifiers.id_sha256, "SHA-256")
    provider.addAlgorithm("SecretKeyFactory.PBEWITHHMACSHA256", PREFIX + "$PBEWithMacKeyFactory")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.PBEWITHHMACSHA-256", "PBEWITHHMACSHA256")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + NISTObjectIdentifiers.id_sha256, "PBEWITHHMACSHA256")
    provider.addAlgorithm("Mac.PBEWITHHMACSHA256", PREFIX + "$HashMac")
    addHMACAlgorithm(provider, "SHA256", PREFIX + "$HashMac",  PREFIX + "$KeyGenerator")
    addHMACAlias(provider, "SHA256", PKCSObjectIdentifiers.id_hmacWithSHA256)
    addHMACAlias(provider, "SHA256", NISTObjectIdentifiers.id_sha256)
    provider.addAlgorithm("SecretKeyFactory.HMACSHA256", PREFIX + "$KeyFactory")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + PKCSObjectIdentifiers.id_hmacWithSHA256, "HMACSHA256")
    }

}