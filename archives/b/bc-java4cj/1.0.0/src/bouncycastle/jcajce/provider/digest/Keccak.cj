// Keccak.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.Keccak
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::digests::KeccakDigest
use bouncycastle::crypto::macs::HMac
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac

class Keccak {

    public func clone(): Any {
    let d: BCMessageDigest = (super.clone() as BCMessageDigest)
    d.digest = new KeccakDigest((KeccakDigest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.KECCAK-224", PREFIX + "$Digest224")
    provider.addAlgorithm("MessageDigest.KECCAK-288", PREFIX + "$Digest288")
    provider.addAlgorithm("MessageDigest.KECCAK-256", PREFIX + "$Digest256")
    provider.addAlgorithm("MessageDigest.KECCAK-384", PREFIX + "$Digest384")
    provider.addAlgorithm("MessageDigest.KECCAK-512", PREFIX + "$Digest512")
    addHMACAlgorithm(provider, "KECCAK224", PREFIX + "$HashMac224", PREFIX + "$KeyGenerator224")
    addHMACAlgorithm(provider, "KECCAK256", PREFIX + "$HashMac256", PREFIX + "$KeyGenerator256")
    addHMACAlgorithm(provider, "KECCAK288", PREFIX + "$HashMac288", PREFIX + "$KeyGenerator288")
    addHMACAlgorithm(provider, "KECCAK384", PREFIX + "$HashMac384", PREFIX + "$KeyGenerator384")
    addHMACAlgorithm(provider, "KECCAK512", PREFIX + "$HashMac512", PREFIX + "$KeyGenerator512")
    }

}