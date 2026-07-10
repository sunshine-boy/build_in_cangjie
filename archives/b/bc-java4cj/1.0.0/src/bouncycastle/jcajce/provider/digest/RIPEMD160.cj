// RIPEMD160.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.RIPEMD160
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::asn1::iana::IANAObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::digests::RIPEMD160Digest
use bouncycastle::crypto::macs::HMac
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::PBESecretKeyFactory

class RIPEMD160 {

    public func clone(): Any {
    let d: Digest = (super.clone() as Digest)
    d.digest = new RIPEMD160Digest((RIPEMD160Digest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.RIPEMD160", PREFIX + "$Digest")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + TeleTrusTObjectIdentifiers.ripemd160, "RIPEMD160")
    addHMACAlgorithm(provider, "RIPEMD160", PREFIX + "$HashMac", PREFIX + "$KeyGenerator")
    addHMACAlias(provider, "RIPEMD160", IANAObjectIdentifiers.hmacRIPEMD160)
    provider.addAlgorithm("SecretKeyFactory.PBEWITHHMACRIPEMD160", PREFIX + "$PBEWithHmacKeyFactory")
    provider.addAlgorithm("Mac.PBEWITHHMACRIPEMD160", PREFIX + "$PBEWithHmac")
    }

}