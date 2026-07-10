// Tiger.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.Tiger
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::asn1::iana::IANAObjectIdentifiers
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::digests::TigerDigest
use bouncycastle::crypto::macs::HMac
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::PBESecretKeyFactory

class Tiger {

    public func clone(): Any {
    let d: Digest = (super.clone() as Digest)
    d.digest = new TigerDigest((TigerDigest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.TIGER", PREFIX + "$Digest")
    provider.addAlgorithm("MessageDigest.Tiger", PREFIX + "$Digest")
    // JDK 1.1.
    addHMACAlgorithm(provider, "TIGER", PREFIX + "$HashMac", PREFIX + "$KeyGenerator")
    addHMACAlias(provider, "TIGER", IANAObjectIdentifiers.hmacTIGER)
    provider.addAlgorithm("SecretKeyFactory.PBEWITHHMACTIGER", PREFIX + "$PBEWithMacKeyFactory")
    }

}