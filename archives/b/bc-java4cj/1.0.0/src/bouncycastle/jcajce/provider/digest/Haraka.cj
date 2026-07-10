// Haraka.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.Haraka
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::crypto::digests::Haraka256Digest
use bouncycastle::crypto::digests::Haraka512Digest
use bouncycastle::jcajce::provider::config::ConfigurableProvider

class Haraka {

    public func clone(): Any {
    let d: Digest256 = (super.clone() as Digest256)
    d.digest = new Haraka256Digest((Haraka256Digest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.HARAKA-256", PREFIX + "$Digest256")
    provider.addAlgorithm("MessageDigest.HARAKA-512", PREFIX + "$Digest512")
    }

}