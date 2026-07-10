// HC256.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.HC256
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::HC256Engine
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseStreamCipher
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class HC256 {

    public func engineToString(): String {
    return "HC256 IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.HC256", PREFIX + "$Base")
    provider.addAlgorithm("KeyGenerator.HC256", PREFIX + "$KeyGen")
    provider.addAlgorithm("AlgorithmParameters.HC256", PREFIX + "$AlgParams")
    }

}