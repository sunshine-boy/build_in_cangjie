// MD5.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.MD5
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::asn1::iana::IANAObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::digests::MD5Digest
use bouncycastle::crypto::macs::HMac
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac

class MD5 {

    public func clone(): Any {
    let d: Digest = (super.clone() as Digest)
    d.digest = new MD5Digest((MD5Digest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.MD5", PREFIX + "$Digest")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + PKCSObjectIdentifiers.md5, "MD5")
    addHMACAlgorithm(provider, "MD5", PREFIX + "$HashMac", PREFIX + "$KeyGenerator")
    addHMACAlias(provider, "MD5", IANAObjectIdentifiers.hmacMD5)
    }

}