// GOST3411.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.GOST3411
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::digests::GOST3411Digest
use bouncycastle::crypto::digests::GOST3411_2012_256Digest
use bouncycastle::crypto::digests::GOST3411_2012_512Digest
use bouncycastle::crypto::macs::HMac
use bouncycastle::internal::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::PBESecretKeyFactory

class GOST3411 {

    public func clone(): Any {
    let d: Digest = (super.clone() as Digest)
    d.digest = new GOST3411Digest((GOST3411Digest)digest)
    return d
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("MessageDigest.GOST3411", PREFIX + "$Digest")
    provider.addAlgorithm("Alg.Alias.MessageDigest.GOST", "GOST3411")
    provider.addAlgorithm("Alg.Alias.MessageDigest.GOST-3411", "GOST3411")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + CryptoProObjectIdentifiers.gostR3411, "GOST3411")
    addHMACAlgorithm(provider, "GOST3411", PREFIX + "$HashMac", PREFIX + "$KeyGenerator")
    addHMACAlias(provider, "GOST3411", CryptoProObjectIdentifiers.gostR3411)
    provider.addAlgorithm("MessageDigest.GOST3411-2012-256", PREFIX + "$Digest2012_256")
    provider.addAlgorithm("Alg.Alias.MessageDigest.GOST-2012-256", "GOST3411-2012-256")
    provider.addAlgorithm("Alg.Alias.MessageDigest.GOST-3411-2012-256", "GOST3411-2012-256")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + RosstandartObjectIdentifiers.id_tc26_gost_3411_12_256, "GOST3411-2012-256")
    addHMACAlgorithm(provider, "GOST3411-2012-256", PREFIX + "$HashMac2012_256", PREFIX + "$KeyGenerator2012_256")
    addHMACAlias(provider, "GOST3411-2012-256", RosstandartObjectIdentifiers.id_tc26_hmac_gost_3411_12_256)
    provider.addAlgorithm("MessageDigest.GOST3411-2012-512", PREFIX + "$Digest2012_512")
    provider.addAlgorithm("Alg.Alias.MessageDigest.GOST-2012-512", "GOST3411-2012-512")
    provider.addAlgorithm("Alg.Alias.MessageDigest.GOST-3411-2012-512", "GOST3411-2012-512")
    provider.addAlgorithm("Alg.Alias.MessageDigest." + RosstandartObjectIdentifiers.id_tc26_gost_3411_12_512, "GOST3411-2012-512")
    addHMACAlgorithm(provider, "GOST3411-2012-512", PREFIX + "$HashMac2012_512", PREFIX + "$KeyGenerator2012_512")
    addHMACAlias(provider, "GOST3411-2012-512", RosstandartObjectIdentifiers.id_tc26_hmac_gost_3411_12_512)
    provider.addAlgorithm("SecretKeyFactory.PBEWITHHMACGOST3411", PREFIX + "$PBEWithMacKeyFactory")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + CryptoProObjectIdentifiers.gostR3411, "PBEWITHHMACGOST3411")
    }

}