// Salsa20.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.Salsa20
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::Salsa20Engine
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseStreamCipher
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class Salsa20 {

    public func engineToString(): String {
    return "Salsa20 IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.SALSA20", PREFIX + "$Base")
    provider.addAlgorithm("KeyGenerator.SALSA20", PREFIX + "$KeyGen")
    provider.addAlgorithm("AlgorithmParameters.SALSA20", PREFIX + "$AlgParams")
    }

}