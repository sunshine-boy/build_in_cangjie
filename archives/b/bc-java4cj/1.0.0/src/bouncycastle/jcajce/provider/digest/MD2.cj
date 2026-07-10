// MD2.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.MD2
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::digests::MD2Digest
use bouncycastle::crypto::macs::HMac
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac

class MD2 {

    public func clone(): Any {
    let d: Digest = (super.clone() as Digest)
    d.digest = new MD2Digest((MD2Digest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.MD2", PREFIX + "$Digest")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + PKCSObjectIdentifiers.md2, "MD2")
    addHMACAlgorithm(provider, "MD2", PREFIX + "$HashMac", PREFIX + "$KeyGenerator")
    }

}