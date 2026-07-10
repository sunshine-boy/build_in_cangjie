// SHA1.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.SHA1
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::asn1::iana::IANAObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::digests::SHA1InterleaveDigest
use bouncycastle::crypto::macs::HMac
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BaseSecretKeyFactory
use bouncycastle::jcajce::provider::symmetric::util::PBESecretKeyFactory

class SHA1 {

    public func clone(): Any {
    let d: Digest = (super.clone() as Digest)
    d.digest = new SHA1Digest((SHA1Digest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.SHA-1", PREFIX + "$Digest")
    provider.addAlgorithm("Alg.Alias.MessageDigest.SHA1", "SHA-1")
    provider.addAlgorithm("Alg.Alias.MessageDigest.SHA", "SHA-1")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + OIWObjectIdentifiers.idSHA1, "SHA-1")
    provider.addAlgorithm("MessageDigest.SHA1-INTERLEAVE", PREFIX + "$DigestInterleave")
    provider.addAlgorithm("Alg.Alias.MessageDigest.SHA-1-INTERLEAVE", "SHA1-INTERLEAVE")
    addHMACAlgorithm(provider, "SHA1", PREFIX + "$HashMac", PREFIX + "$KeyGenerator")
    addHMACAlias(provider, "SHA1", PKCSObjectIdentifiers.id_hmacWithSHA1)
    addHMACAlias(provider, "SHA1", IANAObjectIdentifiers.hmacSHA1)
    provider.addAlgorithm("Mac.PBEWITHHMACSHA", PREFIX + "$SHA1Mac")
    provider.addAlgorithm("Mac.PBEWITHHMACSHA1", PREFIX + "$SHA1Mac")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.PBEWITHHMACSHA", "PBEWITHHMACSHA1")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + OIWObjectIdentifiers.idSHA1, "PBEWITHHMACSHA1")
    provider.addAlgorithm("Alg.Alias.Mac." + OIWObjectIdentifiers.idSHA1, "PBEWITHHMACSHA")
    provider.addAlgorithm("SecretKeyFactory.PBEWITHHMACSHA1", PREFIX + "$PBEWithMacKeyFactory")
    provider.addAlgorithm("SecretKeyFactory.HMACSHA1", PREFIX + "$KeyFactory")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + PKCSObjectIdentifiers.id_hmacWithSHA1, "HMACSHA1")
    }

}