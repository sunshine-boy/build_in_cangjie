// DSTU7564.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.DSTU7564
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::asn1::ua::UAObjectIdentifiers
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::digests::DSTU7564Digest
use bouncycastle::crypto::macs::DSTU7564Mac
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac

class DSTU7564 {

    public func clone(): Any {
    let d: BCMessageDigest = (super.clone() as BCMessageDigest)
    d.digest = new DSTU7564Digest((DSTU7564Digest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.DSTU7564-256", PREFIX + "$Digest256")
    provider.addAlgorithm("MessageDigest.DSTU7564-384", PREFIX + "$Digest384")
    provider.addAlgorithm("MessageDigest.DSTU7564-512", PREFIX + "$Digest512")
    provider.addAlgorithm("MessageDigest", UAObjectIdentifiers.dstu7564digest_256, PREFIX + "$Digest256")
    provider.addAlgorithm("MessageDigest", UAObjectIdentifiers.dstu7564digest_384, PREFIX + "$Digest384")
    provider.addAlgorithm("MessageDigest", UAObjectIdentifiers.dstu7564digest_512, PREFIX + "$Digest512")
    addHMACAlgorithm(provider, "DSTU7564-256", PREFIX + "$HashMac256", PREFIX + "$KeyGenerator256")
    addHMACAlgorithm(provider, "DSTU7564-384", PREFIX + "$HashMac384", PREFIX + "$KeyGenerator384")
    addHMACAlgorithm(provider, "DSTU7564-512", PREFIX + "$HashMac512", PREFIX + "$KeyGenerator512")
    addHMACAlias(provider, "DSTU7564-256", UAObjectIdentifiers.dstu7564mac_256)
    addHMACAlias(provider, "DSTU7564-384", UAObjectIdentifiers.dstu7564mac_384)
    addHMACAlias(provider, "DSTU7564-512", UAObjectIdentifiers.dstu7564mac_512)
    }

}