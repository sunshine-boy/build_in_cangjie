// RIPEMD256.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.RIPEMD256
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::digests::RIPEMD256Digest
use bouncycastle::crypto::macs::HMac
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac

class RIPEMD256 {

    public func clone(): Any {
    let d: Digest = (super.clone() as Digest)
    d.digest = new RIPEMD256Digest((RIPEMD256Digest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.RIPEMD256", PREFIX + "$Digest")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + TeleTrusTObjectIdentifiers.ripemd256, "RIPEMD256")
    addHMACAlgorithm(provider, "RIPEMD256", PREFIX + "$HashMac", PREFIX + "$KeyGenerator")
    }

}