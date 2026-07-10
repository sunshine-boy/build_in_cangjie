// Blake2b.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.Blake2b
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::crypto::digests::Blake2bDigest
use bouncycastle::internal::asn1::misc::MiscObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider

class Blake2b {

    public func clone(): Any {
    let d: Blake2b512 = (super.clone() as Blake2b512)
    d.digest = new Blake2bDigest((Blake2bDigest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.BLAKE2B-512", PREFIX + "$Blake2b512")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + MiscObjectIdentifiers.id_blake2b512, "BLAKE2B-512")
    provider.addAlgorithm("MessageDigest.BLAKE2B-384", PREFIX + "$Blake2b384")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + MiscObjectIdentifiers.id_blake2b384, "BLAKE2B-384")
    provider.addAlgorithm("MessageDigest.BLAKE2B-256", PREFIX + "$Blake2b256")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + MiscObjectIdentifiers.id_blake2b256, "BLAKE2B-256")
    provider.addAlgorithm("MessageDigest.BLAKE2B-160", PREFIX + "$Blake2b160")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + MiscObjectIdentifiers.id_blake2b160, "BLAKE2B-160")
    }

}