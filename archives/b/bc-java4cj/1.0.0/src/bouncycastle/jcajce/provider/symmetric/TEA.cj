// TEA.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.TEA
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::TEAEngine
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class TEA {

    public func engineToString(): String {
    return "TEA IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.TEA", PREFIX + "$ECB")
    provider.addAlgorithm("KeyGenerator.TEA", PREFIX + "$KeyGen")
    provider.addAlgorithm("AlgorithmParameters.TEA", PREFIX + "$AlgParams")
    }

}