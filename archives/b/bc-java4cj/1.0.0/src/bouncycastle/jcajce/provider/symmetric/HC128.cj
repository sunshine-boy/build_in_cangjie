// HC128.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.HC128
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::HC128Engine
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseStreamCipher
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class HC128 {

    public func engineToString(): String {
    return "HC128 IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.HC128", PREFIX + "$Base")
    provider.addAlgorithm("KeyGenerator.HC128", PREFIX + "$KeyGen")
    provider.addAlgorithm("AlgorithmParameters.HC128", PREFIX + "$AlgParams")
    }

}