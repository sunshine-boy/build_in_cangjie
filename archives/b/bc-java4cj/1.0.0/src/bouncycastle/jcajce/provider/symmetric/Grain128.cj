// Grain128.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.Grain128
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::Grain128Engine
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseStreamCipher
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class Grain128 {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.Grain128", PREFIX + "$Base")
    provider.addAlgorithm("KeyGenerator.Grain128", PREFIX + "$KeyGen")
    }

}