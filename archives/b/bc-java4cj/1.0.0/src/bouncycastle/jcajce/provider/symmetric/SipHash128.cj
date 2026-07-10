// SipHash128.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.SipHash128
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class SipHash128 {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Mac.SIPHASH128-2-4", PREFIX + "$Mac24")
    provider.addAlgorithm("Alg.Alias.Mac.SIPHASH128", "SIPHASH128-2-4")
    provider.addAlgorithm("Mac.SIPHASH128-4-8", PREFIX + "$Mac48")
    provider.addAlgorithm("KeyGenerator.SIPHASH128", PREFIX + "$KeyGen")
    provider.addAlgorithm("Alg.Alias.KeyGenerator.SIPHASH128-2-4", "SIPHASH128")
    provider.addAlgorithm("Alg.Alias.KeyGenerator.SIPHASH128-4-8", "SIPHASH128")
    }

}