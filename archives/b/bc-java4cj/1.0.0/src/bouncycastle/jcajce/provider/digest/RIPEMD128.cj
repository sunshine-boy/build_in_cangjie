// RIPEMD128.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.RIPEMD128
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::digests::RIPEMD128Digest
use bouncycastle::crypto::macs::HMac
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac

class RIPEMD128 {

    public func clone(): Any {
    let d: Digest = (super.clone() as Digest)
    d.digest = new RIPEMD128Digest((RIPEMD128Digest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.RIPEMD128", PREFIX + "$Digest")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + TeleTrusTObjectIdentifiers.ripemd128, "RIPEMD128")
    addHMACAlgorithm(provider, "RIPEMD128", PREFIX + "$HashMac", PREFIX + "$KeyGenerator")
    }

}