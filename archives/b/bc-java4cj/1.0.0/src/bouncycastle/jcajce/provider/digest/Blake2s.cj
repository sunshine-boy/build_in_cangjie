// Blake2s.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.Blake2s
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::crypto::digests::Blake2sDigest
use bouncycastle::internal::asn1::misc::MiscObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider

class Blake2s {

    public func clone(): Any {
    let d: Blake2s256 = (super.clone() as Blake2s256)
    d.digest = new Blake2sDigest((Blake2sDigest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.BLAKE2S-256", PREFIX + "$Blake2s256")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + MiscObjectIdentifiers.id_blake2s256, "BLAKE2S-256")
    provider.addAlgorithm("MessageDigest.BLAKE2S-224", PREFIX + "$Blake2s224")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + MiscObjectIdentifiers.id_blake2s224, "BLAKE2S-224")
    provider.addAlgorithm("MessageDigest.BLAKE2S-160", PREFIX + "$Blake2s160")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + MiscObjectIdentifiers.id_blake2s160, "BLAKE2S-160")
    provider.addAlgorithm("MessageDigest.BLAKE2S-128", PREFIX + "$Blake2s128")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + MiscObjectIdentifiers.id_blake2s128, "BLAKE2S-128")
    }

}