// SHA384.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.SHA384
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::macs::OldHMac
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BaseSecretKeyFactory

class SHA384 {

    public func clone(): Any {
    let d: Digest = (super.clone() as Digest)
    d.digest = new SHA384Digest((SHA384Digest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.SHA-384", PREFIX + "$Digest")
    provider.addAlgorithm("Alg.Alias.MessageDigest.SHA384", "SHA-384")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + NISTObjectIdentifiers.id_sha384, "SHA-384")
    provider.addAlgorithm("Mac.OLDHMACSHA384", PREFIX + "$OldSHA384")
    provider.addAlgorithm("Mac.PBEWITHHMACSHA384", PREFIX + "$HashMac")
    addHMACAlgorithm(provider, "SHA384", PREFIX + "$HashMac",  PREFIX + "$KeyGenerator")
    addHMACAlias(provider, "SHA384", PKCSObjectIdentifiers.id_hmacWithSHA384)
    provider.addAlgorithm("SecretKeyFactory.HMACSHA384", PREFIX + "$KeyFactory")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + PKCSObjectIdentifiers.id_hmacWithSHA384, "HMACSHA384")
    }

}