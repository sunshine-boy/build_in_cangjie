// SHA224.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.SHA224
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::digests::SHA224Digest
use bouncycastle::crypto::macs::HMac
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BaseSecretKeyFactory

class SHA224 {

    public func clone(): Any {
    let d: Digest = (super.clone() as Digest)
    d.digest = new SHA224Digest((SHA224Digest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.SHA-224", PREFIX + "$Digest")
    provider.addAlgorithm("Alg.Alias.MessageDigest.SHA224", "SHA-224")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + NISTObjectIdentifiers.id_sha224, "SHA-224")
    provider.addAlgorithm("Mac.PBEWITHHMACSHA224", PREFIX + "$HashMac")
    addHMACAlgorithm(provider, "SHA224", PREFIX + "$HashMac",  PREFIX + "$KeyGenerator")
    addHMACAlias(provider, "SHA224", PKCSObjectIdentifiers.id_hmacWithSHA224)
    provider.addAlgorithm("SecretKeyFactory.HMACSHA224", PREFIX + "$KeyFactory")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + PKCSObjectIdentifiers.id_hmacWithSHA224, "HMACSHA224")
    }

}