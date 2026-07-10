// Grainv1.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.Grainv1
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::Grainv1Engine
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseStreamCipher
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class Grainv1 {

    public func engineToString(): String {
    return "Grainv1 IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.Grainv1", PREFIX + "$Base")
    provider.addAlgorithm("KeyGenerator.Grainv1", PREFIX + "$KeyGen")
    provider.addAlgorithm("AlgorithmParameters.Grainv1", PREFIX + "$AlgParams")
    }

}