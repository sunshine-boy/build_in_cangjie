// Whirlpool.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.Whirlpool
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::digests::WhirlpoolDigest
use bouncycastle::crypto::macs::HMac
use bouncycastle::internal::asn1::iso::ISOIECObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac

class Whirlpool {

    public func clone(): Any {
    let d: Digest = (super.clone() as Digest)
    d.digest = new WhirlpoolDigest((WhirlpoolDigest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.WHIRLPOOL", PREFIX + "$Digest")
    provider.addAlgorithm("MessageDigest", ISOIECObjectIdentifiers.whirlpool, PREFIX + "$Digest")
    addHMACAlgorithm(provider, "WHIRLPOOL", PREFIX + "$HashMac", PREFIX + "$KeyGenerator")
    }

}