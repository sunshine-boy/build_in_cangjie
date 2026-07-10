// RIPEMD320.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.RIPEMD320
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::digests::RIPEMD320Digest
use bouncycastle::crypto::macs::HMac
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac

class RIPEMD320 {

    public func clone(): Any {
    let d: Digest = (super.clone() as Digest)
    d.digest = new RIPEMD320Digest((RIPEMD320Digest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.RIPEMD320", PREFIX + "$Digest")
    addHMACAlgorithm(provider, "RIPEMD320", PREFIX + "$HashMac", PREFIX + "$KeyGenerator")
    }

}