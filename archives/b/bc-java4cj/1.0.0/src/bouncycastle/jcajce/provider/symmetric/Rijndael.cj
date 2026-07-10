// Rijndael.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.Rijndael
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::engines::RijndaelEngine
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BlockCipherProvider
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use bouncycastle::jcajce::provider::util::AlgorithmProvider

class Rijndael {

    public func get(): BlockCipher {
    return RijndaelEngine()
    }

    public func engineToString(): String {
    return "Rijndael IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.RIJNDAEL", PREFIX + "$ECB")
    provider.addAlgorithm("KeyGenerator.RIJNDAEL", PREFIX + "$KeyGen")
    provider.addAlgorithm("AlgorithmParameters.RIJNDAEL", PREFIX + "$AlgParams")
    }

}