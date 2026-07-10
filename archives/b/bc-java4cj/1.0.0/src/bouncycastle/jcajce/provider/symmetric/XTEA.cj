// XTEA.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.XTEA
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::XTEAEngine
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class XTEA {

    public func engineToString(): String {
    return "XTEA IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.XTEA", PREFIX + "$ECB")
    provider.addAlgorithm("KeyGenerator.XTEA", PREFIX + "$KeyGen")
    provider.addAlgorithm("AlgorithmParameters.XTEA", PREFIX + "$AlgParams")
    }

}