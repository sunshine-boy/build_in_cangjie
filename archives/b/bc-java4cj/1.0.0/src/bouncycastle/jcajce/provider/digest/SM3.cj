// SM3.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.SM3
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::digests::SM3Digest
use bouncycastle::crypto::macs::HMac
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac

class SM3 {

    public func clone(): Any {
    let d: Digest = (super.clone() as Digest)
    d.digest = new SM3Digest((SM3Digest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.SM3", PREFIX + "$Digest")
    provider.addAlgorithm("Alg.Alias.MessageDigest.SM3", "SM3")
    provider.addAlgorithm("Alg.Alias.MessageDigest.1.2.156.197.1.401", "SM3")
    // old draft OID - deprecated
    provider.addAlgorithm("Alg.Alias.MessageDigest." + GMObjectIdentifiers.sm3, "SM3")
    addHMACAlgorithm(provider, "SM3", PREFIX + "$HashMac", PREFIX + "$KeyGenerator")
    addHMACAlias(provider, "SM3", GMObjectIdentifiers.hmac_sm3)
    }

}