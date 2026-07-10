// Blake3.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.Blake3
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::crypto::digests::Blake3Digest
use bouncycastle::internal::asn1::misc::MiscObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider

class Blake3 {

    public func clone(): Any {
    let d: Blake3_256 = (super.clone() as Blake3_256)
    d.digest = new Blake3Digest((Blake3Digest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.BLAKE3-256", PREFIX + "$Blake3_256")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + MiscObjectIdentifiers.blake3_256, "BLAKE3-256")
    }

}