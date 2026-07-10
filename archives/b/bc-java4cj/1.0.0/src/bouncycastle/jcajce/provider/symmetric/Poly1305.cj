// Poly1305.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.Poly1305
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::generators::Poly1305KeyGenerator
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class Poly1305 {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Mac.POLY1305", PREFIX + "$Mac")
    provider.addAlgorithm("KeyGenerator.POLY1305", PREFIX + "$KeyGen")
    }

}