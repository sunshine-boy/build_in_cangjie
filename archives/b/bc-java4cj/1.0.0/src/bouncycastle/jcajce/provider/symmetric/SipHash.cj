// SipHash.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.SipHash
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class SipHash {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Mac.SIPHASH-2-4", PREFIX + "$Mac24")
    provider.addAlgorithm("Alg.Alias.Mac.SIPHASH", "SIPHASH-2-4")
    provider.addAlgorithm("Mac.SIPHASH-4-8", PREFIX + "$Mac48")
    provider.addAlgorithm("KeyGenerator.SIPHASH", PREFIX + "$KeyGen")
    provider.addAlgorithm("Alg.Alias.KeyGenerator.SIPHASH-2-4", "SIPHASH")
    provider.addAlgorithm("Alg.Alias.KeyGenerator.SIPHASH-4-8", "SIPHASH")
    }

}